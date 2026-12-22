//! Bounded lexical query-block plan for the served read proof.

use super::*;
use crate::resolver::{MergedJoin, QueryBlock, QueryBlockId, QueryBlockKind, outer_scopes};
use std::collections::{HashMap, HashSet};

pub const MAX_QUERY_BLOCKS: usize = 128;
pub const MAX_BLOCK_DEPTH: usize = 32;
pub const MAX_PLANNED_RELATIONS: usize = 256;
const MAX_PLANNED_VALUES: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanMismatch {
    RelationPlanMismatch,
    RelationPlanCapExceeded,
    ParserWorkBudgetExceeded,
    UnsupportedShape,
    RecursiveCte,
}

impl PlanMismatch {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RelationPlanMismatch => "relation_plan_mismatch",
            Self::RelationPlanCapExceeded => "relation_plan_cap_exceeded",
            Self::ParserWorkBudgetExceeded => "parser_work_budget_exceeded",
            Self::UnsupportedShape => "query scope is not exactly representable",
            Self::RecursiveCte => "recursive CTE dependency is not supported",
        }
    }
}

fn normalized_part(part: &RawNamePart) -> String {
    match part.quoting {
        QuoteSemantics::Quoted => part.text.clone(),
        QuoteSemantics::Unquoted => part.text.to_ascii_uppercase(),
    }
}

fn object_key(object: &ObjectRef) -> (Option<String>, String) {
    (object.schema.clone(), object.name.clone())
}

/// Independent recursive collector must see exactly the same catalog targets.
/// The collector retains source spelling; both sides come from the same parsed
/// statement, so an unequal spelling is itself a refusal, including quotes.
pub fn planned_relations_match_base_objects(
    plan: &SemanticReadPlan,
    base_objects: &[ObjectRef],
) -> Result<(), PlanMismatch> {
    let planned: HashSet<_> = plan
        .relations
        .iter()
        .map(|name| {
            let parts = &name.parts;
            let last = parts.last().expect("planner emits nonempty names");
            let schema = (parts.len() > 1).then(|| parts[parts.len() - 2].text.clone());
            (schema, last.text.clone())
        })
        .collect();
    let collected: HashSet<_> = base_objects.iter().map(object_key).collect();
    if planned == collected {
        Ok(())
    } else {
        Err(PlanMismatch::RelationPlanMismatch)
    }
}

/// What Oracle no longer sees outside a pivot.
struct Pivot {
    /// The columns it aggregates and turns.
    consumed: HashSet<String>,
    /// The names of its source.
    sources: Vec<RelationQualifier>,
}

impl Pivot {
    fn hides(&self, name: &[QualifierPart]) -> bool {
        let Some((column, qualifier)) = name.split_last() else {
            return false;
        };
        self.consumed.contains(&column.0)
            || self
                .sources
                .iter()
                .any(|source| qualifier.starts_with(source))
    }
}

/// The output name Oracle gives a selected column. An attribute of an object
/// column (`t.addr.city`) is called `ADDR.CITY`, so its last part names nothing.
/// The syntax does not tell it from a JSON path; both need an alias to be seen.
fn output_name(item: &SelectItem, select: &Select) -> Option<RawNamePart> {
    let parts = match item {
        SelectItem::ExprWithAlias { alias, .. } => return Some(raw_name_part(alias)),
        SelectItem::UnnamedExpr(Expr::Identifier(name)) => return Some(raw_name_part(name)),
        SelectItem::UnnamedExpr(Expr::CompoundIdentifier(parts)) => parts,
        _ => return None,
    };
    let is_column = match parts.as_slice() {
        [_, _] => true,
        [owner, table, _] => {
            let sources = select_scope_qualifiers(select);
            sources.contains(&vec![qualifier_part(owner), qualifier_part(table)])
                && !sources.contains(&vec![qualifier_part(owner)])
        }
        _ => false,
    };
    parts.last().filter(|_| is_column).map(raw_name_part)
}

struct QueryFrame {
    block: QueryBlockId,
    direct_select: Option<usize>,
    ctes: HashSet<String>,
    cte_order: HashMap<String, usize>,
    active_cte: Option<String>,
}

/// How many sources of each sort a block had before a certain one.
#[derive(Clone, Copy, Default)]
struct SourceMark {
    relations: usize,
    aliases: usize,
    ctes: usize,
    cte_refs: usize,
    cte_source_aliases: usize,
    derived_sources: usize,
}

struct BlockWalker {
    blocks: Vec<QueryBlock>,
    query_frames: Vec<QueryFrame>,
    /// The block of every query, select and join scope being visited. A query's
    /// own block is on top while its `ORDER BY` is.
    open_blocks: Vec<QueryBlockId>,
    builtin_contexts: Vec<BuiltinIdentifierContext>,
    query_kinds: HashMap<usize, QueryBlockKind>,
    derived_aliases: HashMap<usize, (QueryBlockId, RawNamePart)>,
    branch_selects: HashSet<usize>,
    /// The column list of a CTE: `WITH w(a, b) AS …`.
    cte_columns: HashMap<usize, Vec<RawNamePart>>,
    renamed_columns: Vec<(QueryBlockId, Vec<RawNamePart>)>,
    pivots: Vec<Pivot>,
    open_pivots: Vec<usize>,
    /// Every value name with the pivots it stands in.
    pivot_values: Vec<(RelationQualifier, Vec<usize>)>,
    order_alias_expressions: HashSet<*const Expr>,
    /// The first source of the join tree (or pivot) each of these conditions can see.
    condition_sources: HashMap<*const Expr, *const TableFactor>,
    source_marks: HashMap<*const TableFactor, SourceMark>,
    applied: HashSet<*const TableFactor>,
    metric_expressions: Vec<*const Expr>,
    model_expressions: Vec<*const Expr>,
    relation_count: usize,
    value_count: usize,
}

impl BlockWalker {
    fn new() -> Self {
        Self {
            blocks: Vec::new(),
            query_frames: Vec::new(),
            open_blocks: Vec::new(),
            builtin_contexts: Vec::new(),
            query_kinds: HashMap::new(),
            derived_aliases: HashMap::new(),
            branch_selects: HashSet::new(),
            cte_columns: HashMap::new(),
            renamed_columns: Vec::new(),
            pivots: Vec::new(),
            open_pivots: Vec::new(),
            pivot_values: Vec::new(),
            order_alias_expressions: HashSet::new(),
            condition_sources: HashMap::new(),
            source_marks: HashMap::new(),
            applied: HashSet::new(),
            metric_expressions: Vec::new(),
            model_expressions: Vec::new(),
            relation_count: 0,
            value_count: 0,
        }
    }

    fn current_block(&self) -> Option<QueryBlockId> {
        self.open_blocks.last().copied()
    }

    fn add_block(
        &mut self,
        parent: Option<QueryBlockId>,
        kind: QueryBlockKind,
    ) -> Result<QueryBlockId, PlanMismatch> {
        if self.blocks.len() >= MAX_QUERY_BLOCKS {
            return Err(PlanMismatch::RelationPlanCapExceeded);
        }
        let mut depth = 0;
        let mut ancestor = parent;
        while let Some(id) = ancestor {
            depth += 1;
            ancestor = self.blocks[id.0].parent;
        }
        if depth >= MAX_BLOCK_DEPTH {
            return Err(PlanMismatch::RelationPlanCapExceeded);
        }
        let id = QueryBlockId(self.blocks.len());
        self.blocks.push(QueryBlock {
            id,
            parent,
            kind,
            relations: Vec::new(),
            cte_refs: Vec::new(),
            cte_source_aliases: Vec::new(),
            correlated_outer_refs: Vec::new(),
            values: Vec::new(),
            statement_scope: StatementScope::default(),
            projected_columns: Vec::new(),
            cte_definitions: Vec::new(),
            derived_sources: Vec::new(),
        });
        Ok(id)
    }

    fn mark(&self) -> Option<SourceMark> {
        let block = &self.blocks[self.current_block()?.0];
        Some(SourceMark {
            relations: block.statement_scope.relations.len(),
            aliases: block.statement_scope.aliases.len(),
            ctes: block.statement_scope.common_table_expressions.len(),
            cte_refs: block.cte_refs.len(),
            cte_source_aliases: block.cte_source_aliases.len(),
            derived_sources: block.derived_sources.len(),
        })
    }

    /// Open a scope with the sources the current block has gained since `from`.
    fn open_join_scope(&mut self, from: SourceMark) -> Result<(), PlanMismatch> {
        let owner = self.current_block().ok_or(PlanMismatch::UnsupportedShape)?;
        let id = self.add_block(Some(owner), QueryBlockKind::JoinScope)?;
        let (before, after) = self.blocks.split_at_mut(id.0);
        let (block, scope) = (&before[owner.0], &mut after[0]);
        scope.statement_scope.relations =
            block.statement_scope.relations[from.relations..].to_vec();
        scope.statement_scope.aliases = block.statement_scope.aliases[from.aliases..].to_vec();
        scope.statement_scope.common_table_expressions =
            block.statement_scope.common_table_expressions[from.ctes..].to_vec();
        scope.cte_refs = block.cte_refs[from.cte_refs..].to_vec();
        scope.cte_source_aliases = block.cte_source_aliases[from.cte_source_aliases..].to_vec();
        scope.derived_sources = block.derived_sources[from.derived_sources..].to_vec();
        self.open_blocks.push(id);
        self.builtin_contexts
            .push(BuiltinIdentifierContext::default());
        Ok(())
    }

    fn close_join_scope(&mut self) {
        self.open_blocks.pop();
        self.builtin_contexts.pop();
    }

    /// Note what every condition in this join tree can see. `is_whole` tells that
    /// the tree is the complete `FROM` list, whose last condition sees all of it.
    fn note_joins(&mut self, tree: &TableWithJoins, is_whole: bool) {
        self.note_source(&tree.relation);
        for (index, join) in tree.joins.iter().enumerate() {
            self.note_source(&join.relation);
            if matches!(
                join.join_operator,
                sqlparser::ast::JoinOperator::CrossApply | sqlparser::ast::JoinOperator::OuterApply
            ) {
                self.applied.insert(&join.relation);
            }
            if let Some(sqlparser::ast::JoinConstraint::On(condition)) =
                join_constraint(&join.join_operator)
                && !(is_whole && index + 1 == tree.joins.len())
            {
                self.condition_sources.insert(condition, &tree.relation);
            }
        }
    }

    fn note_source(&mut self, factor: &TableFactor) {
        match factor {
            TableFactor::NestedJoin {
                table_with_joins, ..
            } => self.note_joins(table_with_joins, false),
            TableFactor::Pivot {
                table,
                aggregate_functions,
                value_column,
                default_on_null,
                ..
            } => {
                let inside = aggregate_functions
                    .iter()
                    .map(|item| &item.expr)
                    .chain(value_column)
                    .chain(default_on_null);
                for expression in inside {
                    self.condition_sources.insert(expression, table.as_ref());
                }
                self.note_source(table);
            }
            TableFactor::Unpivot { table, columns, .. } => {
                for item in columns {
                    self.condition_sources.insert(&item.expr, table.as_ref());
                }
                self.note_source(table);
            }
            _ => {}
        }
    }

    fn mark_set_branches(&mut self, body: &SetExpr) -> Result<(), PlanMismatch> {
        match body {
            SetExpr::Select(_) => Ok(()),
            SetExpr::SetOperation { left, right, .. } => {
                self.mark_branch(left)?;
                self.mark_branch(right)
            }
            SetExpr::Query(query) => {
                self.query_kinds.insert(
                    query.as_ref() as *const Query as usize,
                    QueryBlockKind::SetOperationBranch,
                );
                Ok(())
            }
            _ => Err(PlanMismatch::UnsupportedShape),
        }
    }

    fn mark_branch(&mut self, body: &SetExpr) -> Result<(), PlanMismatch> {
        match body {
            SetExpr::Select(select) => {
                self.branch_selects.insert(select_id(select));
                Ok(())
            }
            SetExpr::SetOperation { left, right, .. } => {
                self.mark_branch(left)?;
                self.mark_branch(right)
            }
            SetExpr::Query(query) => {
                self.query_kinds.insert(
                    query.as_ref() as *const Query as usize,
                    QueryBlockKind::SetOperationBranch,
                );
                Ok(())
            }
            _ => Err(PlanMismatch::UnsupportedShape),
        }
    }

    fn is_cte(&self, name: &RawName) -> bool {
        if name.parts.len() != 1 {
            return false;
        }
        let key = normalized_part(&name.parts[0]);
        self.query_frames
            .iter()
            .rev()
            .any(|frame| frame.ctes.contains(&key))
    }

    fn add_relation(&mut self, relation: StatementRelation) -> Result<(), PlanMismatch> {
        let block_id = self.current_block().ok_or(PlanMismatch::UnsupportedShape)?;
        if relation.name.db_link.is_some() {
            return Err(PlanMismatch::UnsupportedShape);
        }
        let is_cte = self.is_cte(&relation.name);
        let block = &mut self.blocks[block_id.0];
        if is_cte {
            let key = normalized_part(&relation.name.parts[0]);
            for frame in self.query_frames.iter().rev() {
                let Some(active) = frame.active_cte.as_deref() else {
                    continue;
                };
                if active == key {
                    return Err(PlanMismatch::RecursiveCte);
                }
                if let Some(scope) = self.query_frames.iter().rev().find(|scope| {
                    scope.cte_order.contains_key(active) && scope.cte_order.contains_key(&key)
                }) && scope.cte_order[&key] >= scope.cte_order[active]
                {
                    return Err(PlanMismatch::RecursiveCte);
                }
                break;
            }
            block.cte_refs.push(relation.name.parts[0].clone());
            if let Some(alias) = &relation.alias {
                block
                    .cte_source_aliases
                    .push((relation.name.parts[0].clone(), alias.clone()));
            }
            block
                .statement_scope
                .common_table_expressions
                .push(relation.name.parts[0].clone());
        } else {
            self.relation_count += 1;
            if self.relation_count > MAX_PLANNED_RELATIONS {
                return Err(PlanMismatch::RelationPlanCapExceeded);
            }
            block.relations.push(relation.name.clone());
            block.statement_scope.relations.push(relation.clone());
        }
        if let Some(alias) = relation.alias {
            block.statement_scope.aliases.push(alias);
        }
        Ok(())
    }
}

impl Visitor for BlockWalker {
    type Break = PlanMismatch;

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<Self::Break> {
        // No column is visible in a row limit, so a name there is a call. The
        // parser takes a quoted name after FETCH for a literal.
        let fetches_quoted_name = query.fetch.as_ref().is_some_and(|fetch| {
            matches!(&fetch.quantity, Some(Expr::Value(quantity))
                if matches!(quantity.value, sqlparser::ast::Value::DoubleQuotedString(_)))
        });
        if fetches_quoted_name
            || !value_names(&query.limit_clause).is_empty()
            || !value_names(&query.fetch).is_empty()
        {
            return ControlFlow::Break(PlanMismatch::UnsupportedShape);
        }
        self.order_alias_expressions
            .extend(order_alias_expressions(query));
        let pointer = query as *const Query as usize;
        let kind = if self.query_frames.is_empty() {
            QueryBlockKind::Root
        } else {
            match self.query_kinds.remove(&pointer) {
                Some(kind) => kind,
                None => return ControlFlow::Break(PlanMismatch::UnsupportedShape),
            }
        };
        let parent = self.current_block();
        let block = match self.add_block(parent, kind.clone()) {
            Ok(block) => block,
            Err(error) => return ControlFlow::Break(error),
        };
        if let Some(parent) = parent {
            if let QueryBlockKind::CteDefinition(part) = &kind {
                self.blocks[parent.0]
                    .cte_definitions
                    .push((part.clone(), block));
            }
            if let Some((owner, alias)) = self.derived_aliases.remove(&pointer) {
                self.blocks[owner.0].derived_sources.push((alias, block));
            }
        }
        let mut ctes = self
            .query_frames
            .last()
            .map(|f| f.ctes.clone())
            .unwrap_or_default();
        let mut cte_order = HashMap::new();
        if let Some(with) = &query.with {
            if with.recursive {
                return ControlFlow::Break(PlanMismatch::RecursiveCte);
            }
            for (position, cte) in with.cte_tables.iter().enumerate() {
                let part = raw_name_part(&cte.alias.name);
                let key = normalized_part(&part);
                if !ctes.insert(key) {
                    return ControlFlow::Break(PlanMismatch::RecursiveCte);
                }
                cte_order.insert(normalized_part(&part), position);
                if !cte.alias.columns.is_empty() {
                    self.cte_columns.insert(
                        cte.query.as_ref() as *const Query as usize,
                        cte.alias
                            .columns
                            .iter()
                            .map(|column| raw_name_part(&column.name))
                            .collect(),
                    );
                }
                self.query_kinds.insert(
                    cte.query.as_ref() as *const Query as usize,
                    QueryBlockKind::CteDefinition(part),
                );
            }
        }
        if let Err(error) = self.mark_set_branches(query.body.as_ref()) {
            return ControlFlow::Break(error);
        }
        let direct_select = match query.body.as_ref() {
            SetExpr::Select(select) => Some(select_id(select)),
            _ => None,
        };
        if let Some(columns) = self.cte_columns.remove(&pointer) {
            self.renamed_columns.push((block, columns));
        }
        self.open_blocks.push(block);
        self.builtin_contexts
            .push(BuiltinIdentifierContext::from_query(query));
        self.query_frames.push(QueryFrame {
            block,
            direct_select,
            ctes,
            cte_order,
            active_cte: if let QueryBlockKind::CteDefinition(part) = kind {
                Some(normalized_part(&part))
            } else {
                None
            },
        });
        ControlFlow::Continue(())
    }

    fn post_visit_query(&mut self, _query: &Query) -> ControlFlow<Self::Break> {
        self.query_frames.pop();
        self.open_blocks.pop();
        self.builtin_contexts.pop();
        ControlFlow::Continue(())
    }

    fn pre_visit_select(&mut self, select: &Select) -> ControlFlow<Self::Break> {
        let supported_hierarchy = select.connect_by.is_empty()
            || (select.connect_by.len() == 1
                && matches!(select.from.as_slice(), [source] if source.joins.is_empty() && simple_statement_relation(&source.relation).is_some()));
        if select.into.is_some()
            || !supported_hierarchy
            || !select.lateral_views.is_empty()
            || select.prewhere.is_some()
        {
            return ControlFlow::Break(PlanMismatch::UnsupportedShape);
        }
        let Some(frame) = self.query_frames.last() else {
            return ControlFlow::Break(PlanMismatch::UnsupportedShape);
        };
        let block = if frame.direct_select == Some(select_id(select)) {
            frame.block
        } else if self.branch_selects.contains(&select_id(select)) {
            match self.add_block(Some(frame.block), QueryBlockKind::SetOperationBranch) {
                Ok(id) => id,
                Err(error) => return ControlFlow::Break(error),
            }
        } else {
            return ControlFlow::Break(PlanMismatch::UnsupportedShape);
        };
        self.open_blocks.push(block);
        self.builtin_contexts
            .push(BuiltinIdentifierContext::from_select(select));
        for tree in &select.from {
            self.note_joins(tree, select.from.len() == 1);
        }
        // Only a single plain pair has unambiguous merge ownership. Larger
        // join trees still collect every relation but do not grant a merge.
        for source in &select.from {
            let [join] = source.joins.as_slice() else {
                continue;
            };
            let (Some(left), Some(right)) = (
                simple_statement_relation(&source.relation),
                simple_statement_relation(&join.relation),
            ) else {
                continue;
            };
            let constraint = match &join.join_operator {
                sqlparser::ast::JoinOperator::Join(c)
                | sqlparser::ast::JoinOperator::Inner(c)
                | sqlparser::ast::JoinOperator::Left(c)
                | sqlparser::ast::JoinOperator::LeftOuter(c)
                | sqlparser::ast::JoinOperator::Right(c)
                | sqlparser::ast::JoinOperator::RightOuter(c)
                | sqlparser::ast::JoinOperator::FullOuter(c) => c,
                _ => continue,
            };
            let using_columns = match constraint {
                sqlparser::ast::JoinConstraint::Natural => None,
                sqlparser::ast::JoinConstraint::Using(names) => {
                    let mut columns = Vec::new();
                    for name in names {
                        let [part] = name.0.as_slice() else {
                            return ControlFlow::Break(PlanMismatch::UnsupportedShape);
                        };
                        let Some(ident) = part.as_ident() else {
                            return ControlFlow::Break(PlanMismatch::UnsupportedShape);
                        };
                        columns.push(raw_name_part(ident));
                    }
                    if columns.is_empty() {
                        return ControlFlow::Break(PlanMismatch::UnsupportedShape);
                    }
                    Some(columns)
                }
                _ => continue,
            };
            self.blocks[block.0]
                .statement_scope
                .merged_joins
                .push(MergedJoin {
                    left,
                    right,
                    using_columns,
                });
        }
        for item in &select.projection {
            if let Some(column) = output_name(item, select) {
                self.blocks[block.0].projected_columns.push(column);
            }
        }
        ControlFlow::Continue(())
    }

    fn post_visit_select(&mut self, _select: &Select) -> ControlFlow<Self::Break> {
        self.open_blocks.pop();
        self.builtin_contexts.pop();
        ControlFlow::Continue(())
    }

    fn pre_visit_table_factor(&mut self, factor: &TableFactor) -> ControlFlow<Self::Break> {
        let Some(mark) = self.mark() else {
            return ControlFlow::Break(PlanMismatch::UnsupportedShape);
        };
        self.source_marks.insert(factor, mark);
        match factor {
            TableFactor::Table { args: None, .. } => {
                let Some(relation) = simple_statement_relation(factor) else {
                    return ControlFlow::Break(PlanMismatch::UnsupportedShape);
                };
                if let Err(error) = self.add_relation(relation) {
                    return ControlFlow::Break(error);
                }
            }
            TableFactor::Derived {
                subquery,
                lateral,
                alias,
                ..
            } => {
                let owner = self.current_block();
                let kind = if *lateral || self.applied.contains(&(factor as *const _)) {
                    // It sees the sources to its left, but not itself.
                    if let Err(error) = self.open_join_scope(SourceMark::default()) {
                        return ControlFlow::Break(error);
                    }
                    QueryBlockKind::Lateral
                } else {
                    QueryBlockKind::DerivedTable
                };
                self.query_kinds
                    .insert(subquery.as_ref() as *const Query as usize, kind);
                if let Some(id) = owner {
                    // Without an alias its columns are visible, but no qualifier
                    // reaches them.
                    let name = alias.as_ref().map_or_else(
                        || RawNamePart::unquoted(""),
                        |alias| raw_name_part(&alias.name),
                    );
                    self.derived_aliases.insert(
                        subquery.as_ref() as *const Query as usize,
                        (id, name.clone()),
                    );
                    if alias.is_some() {
                        self.blocks[id.0].statement_scope.aliases.push(name);
                    }
                }
            }
            TableFactor::NestedJoin { .. } | TableFactor::Unpivot { .. } => {}
            TableFactor::Pivot {
                table,
                aggregate_functions,
                value_column,
                default_on_null,
                ..
            } => {
                let consumed = aggregate_functions
                    .iter()
                    .map(|item| &item.expr)
                    .chain(value_column)
                    .chain(default_on_null)
                    .flat_map(value_names)
                    .flat_map(|name| name.parts)
                    .map(|part| normalized_part(&part))
                    .collect();
                let mut sources = Vec::new();
                collect_factor_qualifiers(table, &mut sources);
                self.open_pivots.push(self.pivots.len());
                self.pivots.push(Pivot { consumed, sources });
            }
            TableFactor::Table { args: Some(_), .. }
            | TableFactor::TableFunction { .. }
            | TableFactor::Function { .. }
            | TableFactor::JsonTable { .. }
            | TableFactor::XmlTable { .. } => {
                let parent = self.current_block();
                if let Err(error) = self.add_block(parent, QueryBlockKind::TableFunction) {
                    return ControlFlow::Break(error);
                }
            }
            _ => return ControlFlow::Break(PlanMismatch::UnsupportedShape),
        }
        ControlFlow::Continue(())
    }

    fn post_visit_table_factor(&mut self, factor: &TableFactor) -> ControlFlow<Self::Break> {
        if let TableFactor::Derived { lateral, .. } = factor
            && (*lateral || self.applied.contains(&(factor as *const _)))
        {
            self.close_join_scope();
        }
        if matches!(factor, TableFactor::Pivot { .. }) {
            self.open_pivots.pop();
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expr: &Expr) -> ControlFlow<Self::Break> {
        if let Some(first) = self.condition_sources.get(&(expr as *const Expr)) {
            let Some(mark) = self.source_marks.get(first).copied() else {
                return ControlFlow::Break(PlanMismatch::UnsupportedShape);
            };
            if let Err(error) = self.open_join_scope(mark) {
                return ControlFlow::Break(error);
            }
        }
        if self
            .order_alias_expressions
            .contains(&(expr as *const Expr))
        {
            return ControlFlow::Continue(());
        }
        let (query, kind) = match expr {
            Expr::Exists { subquery, .. } => {
                (Some(subquery.as_ref()), QueryBlockKind::ExistsSubquery)
            }
            Expr::InSubquery { subquery, .. } => {
                (Some(subquery.as_ref()), QueryBlockKind::InSubquery)
            }
            Expr::Subquery(query) => (Some(query.as_ref()), QueryBlockKind::ScalarSubquery),
            _ => (None, QueryBlockKind::ScalarSubquery),
        };
        if let Some(query) = query {
            self.query_kinds
                .insert(query as *const Query as usize, kind);
        }
        if let Expr::Function(function) = expr {
            if let Some(metric) = vector_distance_metric_expr(function) {
                self.metric_expressions.push(metric as *const Expr);
            }
            if let Some(model) = vector_embedding_model_expr(function) {
                self.model_expressions.push(model as *const Expr);
            }
        }
        if self
            .metric_expressions
            .iter()
            .any(|part| std::ptr::eq(*part, expr as *const Expr))
            || self
                .model_expressions
                .iter()
                .any(|part| std::ptr::eq(*part, expr as *const Expr))
        {
            return ControlFlow::Continue(());
        }
        let parts = match expr {
            Expr::Identifier(part) => std::slice::from_ref(part),
            Expr::CompoundIdentifier(parts) => parts.as_slice(),
            _ => return ControlFlow::Continue(()),
        };
        if parts.len() == 1
            && is_semantic_builtin_identifier(
                &parts[0],
                self.builtin_contexts.last().copied().unwrap_or_default(),
            )
        {
            return ControlFlow::Continue(());
        }
        if let Some(name) = raw_name_from_idents(parts, SyntacticRole::ValuePosition)
            && let Some(id) = self.current_block()
        {
            self.value_count += 1;
            if self.value_count > MAX_PLANNED_VALUES {
                return ControlFlow::Break(PlanMismatch::RelationPlanCapExceeded);
            }
            self.pivot_values.push((
                parts.iter().map(qualifier_part).collect(),
                self.open_pivots.clone(),
            ));
            self.blocks[id.0].values.push(name);
        }
        ControlFlow::Continue(())
    }

    fn post_visit_expr(&mut self, expr: &Expr) -> ControlFlow<Self::Break> {
        if let Expr::Function(function) = expr {
            if let Some(metric) = vector_distance_metric_expr(function) {
                let ptr = metric as *const Expr;
                self.metric_expressions
                    .retain(|part| !std::ptr::eq(*part, ptr));
            }
            if let Some(model) = vector_embedding_model_expr(function) {
                let ptr = model as *const Expr;
                self.model_expressions
                    .retain(|part| !std::ptr::eq(*part, ptr));
            }
        }
        if self.condition_sources.contains_key(&(expr as *const Expr)) {
            self.close_join_scope();
        }
        ControlFlow::Continue(())
    }
}

pub(super) fn build(query: &Query) -> Result<SemanticReadPlan, PlanMismatch> {
    let mut walker = BlockWalker::new();
    if let ControlFlow::Break(error) = query.visit(&mut walker) {
        return Err(error);
    }
    if walker.blocks.is_empty() {
        return Err(PlanMismatch::UnsupportedShape);
    }
    // Oracle calls the function of that name instead.
    let is_hidden = |(name, open): &(RelationQualifier, Vec<usize>)| {
        let mut pivots = walker.pivots.iter().enumerate();
        pivots.any(|(index, pivot)| !open.contains(&index) && pivot.hides(name))
    };
    if walker.pivot_values.iter().any(is_hidden) {
        return Err(PlanMismatch::UnsupportedShape);
    }
    // A set query exposes the columns of its branches only when every branch
    // names the same explicit outputs. This deliberately refuses positional
    // or wildcard assumptions at a CTE/derived boundary.
    for index in (0..walker.blocks.len()).rev() {
        let branch_columns = walker
            .blocks
            .iter()
            .filter(|block| {
                block.parent == Some(QueryBlockId(index))
                    && block.kind == QueryBlockKind::SetOperationBranch
            })
            .map(|block| block.projected_columns.clone())
            .collect::<Vec<_>>();
        if let Some(first) = branch_columns.first()
            && !first.is_empty()
            && branch_columns.iter().all(|columns| columns == first)
        {
            walker.blocks[index].projected_columns = first.clone();
        }
    }
    for (block, columns) in std::mem::take(&mut walker.renamed_columns) {
        walker.blocks[block.0].projected_columns = columns;
    }
    let mut relations = Vec::new();
    let mut values = Vec::new();
    let mut seen_relations = HashSet::new();
    let mut seen_values = HashSet::new();
    for block in &mut walker.blocks {
        block
            .values
            .retain(|name| seen_values.insert((block.id, name.clone())));
        for relation in &block.relations {
            if seen_relations.insert(relation.clone()) {
                relations.push(relation.clone());
            }
        }
        for value in &block.values {
            if !values.contains(value) {
                values.push(value.clone());
            }
        }
    }
    for index in 0..walker.blocks.len() {
        let mut correlated = Vec::new();
        for value in &walker.blocks[index].values {
            let Some(first) = value.parts.first() else {
                continue;
            };
            if value.parts.len() < 2 {
                continue;
            }
            let key = normalized_part(first);
            if block_exposes(&walker.blocks[index], &key) {
                continue;
            }
            if outer_scopes(&walker.blocks, QueryBlockId(index))
                .iter()
                .any(|id| block_exposes(&walker.blocks[id.0], &key))
            {
                correlated.push(value.clone());
            }
        }
        walker.blocks[index].correlated_outer_refs = correlated;
    }
    let root_scope = walker.blocks[0].statement_scope.clone();
    Ok(SemanticReadPlan {
        relations,
        values,
        statement_scope: root_scope,
        blocks: walker.blocks,
        shadowed_calls: Vec::new(),
    })
}

fn block_exposes(block: &QueryBlock, qualifier: &str) -> bool {
    block
        .statement_scope
        .aliases
        .iter()
        .any(|part| normalized_part(part) == qualifier)
        || block.statement_scope.relations.iter().any(|relation| {
            relation.alias.is_none()
                && relation
                    .name
                    .parts
                    .last()
                    .is_some_and(|part| normalized_part(part) == qualifier)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The sources `name` can reach, innermost scope first, as Oracle 23ai binds it.
    fn reachable(sql: &str, name: &str) -> Vec<String> {
        let plan = semantic_read_plan_checked(sql).unwrap_or_else(|error| {
            panic!("{sql}: {}", error.as_str());
        });
        let holders: Vec<_> = plan
            .blocks
            .iter()
            .filter(|block| {
                block
                    .values
                    .iter()
                    .any(|value| value.parts[0].text.eq_ignore_ascii_case(name))
            })
            .collect();
        let [block] = holders.as_slice() else {
            panic!("{sql}: {name} is in {} blocks", holders.len());
        };
        std::iter::once(block.id)
            .chain(plan.outer_scopes(block.id))
            .flat_map(|id| {
                let block = &plan.blocks[id.0];
                let tables = block.statement_scope.relations.iter();
                tables
                    .map(|relation| relation.name.parts[0].text.clone())
                    .chain(block.cte_refs.iter().map(|part| part.text.clone()))
                    .chain(
                        block
                            .derived_sources
                            .iter()
                            .map(|(alias, _)| alias.text.clone()),
                    )
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    #[test]
    fn a_name_reaches_only_the_sources_oracle_shows_it() {
        for (sql, sources) in [
            // A join condition sees its own join tree, as far as it is joined.
            ("SELECT 1 FROM a JOIN b ON x = 1 JOIN c ON 1 = 1", "a b"),
            ("SELECT 1 FROM a JOIN b ON 1 = 1 JOIN c ON x = 1", "a b c"),
            ("SELECT 1 FROM c, a JOIN b ON x = 1", "a b"),
            ("SELECT 1 FROM a JOIN b ON x = 1, c", "a b"),
            ("SELECT 1 FROM c JOIN (a JOIN b ON x = 1) ON 1 = 1", "a b"),
            ("SELECT 1 FROM a JOIN (b JOIN c ON 1 = 1) ON x = 1", "a b c"),
            (
                "SELECT 1 FROM a JOIN b ON x = 1 JOIN (SELECT 1 y FROM c) d ON 1 = 1",
                "a b",
            ),
            (
                "WITH w AS (SELECT 1 y FROM c) SELECT 1 FROM a JOIN b ON x = 1 JOIN w ON 1 = 1",
                "a b",
            ),
            (
                "SELECT 1 FROM a JOIN b ON 1 = (SELECT x FROM d) JOIN c ON 1 = 1",
                "d a b",
            ),
            (
                "SELECT 1 FROM c WHERE EXISTS (SELECT 1 FROM a JOIN b ON x = 1 JOIN d ON 1 = 1)",
                "a b c",
            ),
            // An inline view does not see its neighbours, but the query around them.
            ("SELECT 1 FROM c, (SELECT x FROM a) v", "a"),
            (
                "SELECT (SELECT 1 FROM b, (SELECT x FROM a) v) FROM c",
                "a c",
            ),
            (
                "SELECT 1 FROM c, (SELECT 1 y FROM b UNION ALL SELECT x FROM a) v",
                "a",
            ),
            // A lateral one sees what stands to its left.
            ("SELECT 1 FROM a, LATERAL (SELECT x FROM b) v, c", "b a"),
            (
                "SELECT 1 FROM a CROSS APPLY (SELECT x FROM b) v CROSS JOIN c",
                "b a",
            ),
            (
                "SELECT 1 FROM c, a CROSS APPLY (SELECT x FROM b) v",
                "b c a",
            ),
            (
                "SELECT 1 FROM c CROSS JOIN (a CROSS JOIN LATERAL (SELECT x FROM b) v)",
                "b c a",
            ),
            // A CTE sees nothing outside itself.
            ("WITH w AS (SELECT x FROM a) SELECT 1 FROM w, c", "a"),
            (
                "SELECT (WITH w AS (SELECT x FROM a) SELECT 1 FROM w) FROM c",
                "a",
            ),
            (
                "SELECT (WITH w AS (SELECT 1 FROM b, (SELECT x FROM a) v) SELECT 1 FROM w) FROM c",
                "a",
            ),
            // The clauses after a query's body see what its body sees.
            (
                "SELECT 1 FROM c, (SELECT 1 y FROM a ORDER BY x FETCH FIRST 1 ROWS ONLY) v",
                "a",
            ),
            ("SELECT 1 FROM (SELECT 1 y FROM a ORDER BY x) v", "a"),
            // Ordinary clauses and subqueries see everything.
            ("SELECT x FROM a JOIN b ON 1 = 1 JOIN c ON 1 = 1", "a b c"),
            (
                "SELECT 1 FROM a, b WHERE EXISTS (SELECT 1 FROM c WHERE x = 1)",
                "c a b",
            ),
            // A pivot sees the source it turns.
            ("SELECT 1 FROM a PIVOT (SUM(x) FOR y IN (1 AS one)), c", "a"),
        ] {
            assert_eq!(reachable(sql, "x").join(" "), sources, "{sql}");
        }
    }

    #[test]
    fn a_name_where_no_column_is_visible_refuses_the_plan() {
        for sql in [
            "SELECT id FROM a OFFSET x ROWS",
            "SELECT id FROM a FETCH FIRST x ROWS ONLY",
            "SELECT id FROM a FETCH FIRST \"X\" ROWS ONLY",
            "SELECT id FROM a FETCH FIRST \"X\" PERCENT ROWS ONLY",
            "SELECT id FROM a WHERE id IN (SELECT id FROM b FETCH FIRST x ROWS ONLY)",
            "SELECT id FROM a AS OF SCN x",
            "SELECT id FROM a SAMPLE (x)",
            // A pivot consumes what it aggregates and turns.
            "SELECT x FROM a PIVOT (SUM(x) FOR y IN (1 AS one))",
            "SELECT id FROM a PIVOT (SUM(z) FOR x IN (1 AS one)) ORDER BY x",
            "SELECT v.x FROM (SELECT * FROM a PIVOT (SUM(x) FOR y IN (1 AS one))) v",
            "SELECT 1 FROM a PIVOT (SUM(x) FOR y IN (1 AS one)) WHERE EXISTS (SELECT x FROM b)",
            "SELECT x FROM a PIVOT (SUM(a.x.amount) FOR y IN (1 AS one))",
            // The name of its source is gone as well.
            "SELECT a.id FROM a PIVOT (SUM(x) FOR y IN (1 AS one))",
            "SELECT o.a.id FROM o.a PIVOT (SUM(x) FOR y IN (1 AS one))",
            "SELECT a.id FROM (SELECT id, x, y FROM b) a PIVOT (SUM(x) FOR y IN (1 AS one))",
            "WITH a AS (SELECT 1 id, 2 x, 3 y FROM dual) \
             SELECT a.id FROM a PIVOT (SUM(x) FOR y IN (3 AS one)) p",
            "SELECT id FROM a PIVOT (SUM(x) FOR y IN (1 AS one)) ORDER BY a.id",
        ] {
            assert!(semantic_read_plan_checked(sql).is_err(), "{sql}");
        }
        for sql in [
            "SELECT id FROM a ORDER BY id OFFSET :1 ROWS FETCH NEXT 10 ROWS ONLY",
            "SELECT id FROM a FETCH FIRST 5 ROWS ONLY",
            "SELECT id FROM a PIVOT (SUM(x) FOR y IN (1 AS one))",
            "SELECT * FROM (SELECT id, x, y FROM a) PIVOT (SUM(x) FOR y IN (1 AS one))",
            "SELECT c.id FROM c, a PIVOT (SUM(x) FOR y IN (1 AS one))",
        ] {
            assert!(semantic_read_plan_checked(sql).is_ok(), "{sql}");
        }
    }

    #[test]
    fn an_object_attribute_is_not_an_output_of_that_name() {
        let columns = |sql: &str| {
            let plan = semantic_read_plan_checked(sql).expect("an inline view is planned");
            let (_, view) = plan.blocks[0].derived_sources[0];
            plan.blocks[view.0]
                .projected_columns
                .iter()
                .map(|part| part.text.clone())
                .collect::<Vec<_>>()
        };
        for (sql, outputs) in [
            ("SELECT 1 FROM (SELECT t.addr.city FROM o.people t)", ""),
            ("SELECT 1 FROM (SELECT t.addr.city FROM t) v", ""),
            // `o` is an alias here, not the owner of `people`.
            (
                "SELECT 1 FROM (SELECT o.people.city FROM o.people, x o)",
                "",
            ),
            (
                "SELECT 1 FROM (SELECT o.people.addr.city FROM o.people)",
                "",
            ),
            (
                "SELECT 1 FROM (SELECT t.addr.city AS city FROM o.people t)",
                "city",
            ),
            (
                "SELECT 1 FROM (SELECT o.people.id, people.nm, dt FROM o.people)",
                "id nm dt",
            ),
        ] {
            assert_eq!(columns(sql).join(" "), outputs, "{sql}");
        }
    }

    #[test]
    fn a_set_operation_is_ordered_by_its_outputs() {
        for sql in [
            "SELECT id FROM a UNION ALL SELECT id FROM b ORDER BY id",
            "SELECT * FROM a MINUS SELECT * FROM b ORDER BY id DESC NULLS LAST",
            "SELECT v.id FROM (SELECT id FROM a UNION ALL SELECT id FROM b ORDER BY id) v",
        ] {
            let plan = semantic_read_plan_checked(sql).expect("a set operation is planned");
            let set_query = &plan.blocks[plan.blocks.len() - 3];
            assert_eq!(set_query.values, [], "{sql}");
        }
        // Anything but a plain name is still judged.
        let plan = semantic_read_plan_checked(
            "SELECT id FROM a UNION ALL SELECT id FROM b ORDER BY pkg.fn",
        )
        .expect("a set operation is planned");
        assert_eq!(plan.blocks[0].values.len(), 1);
    }

    #[test]
    fn a_cte_column_list_replaces_the_projected_names() {
        let columns = |sql: &str| {
            let plan = semantic_read_plan_checked(sql).expect("a CTE is planned");
            let (_, definition) = plan.blocks[0].cte_definitions[0];
            plan.blocks[definition.0]
                .projected_columns
                .iter()
                .map(|part| part.text.clone())
                .collect::<Vec<_>>()
        };
        for sql in [
            "WITH w(a) AS (SELECT 1 AS x FROM dual) SELECT a FROM w",
            "WITH w(a) AS (SELECT x FROM t UNION ALL SELECT x FROM u) SELECT a FROM w",
            "WITH w(a) AS (SELECT * FROM t) SELECT a FROM w",
        ] {
            assert_eq!(columns(sql), ["a"], "{sql}");
        }
        assert_eq!(
            columns("WITH w AS (SELECT 1 AS x FROM dual) SELECT x FROM w"),
            ["x"]
        );
    }

    #[test]
    fn semantic_read_plan_refuses_depth_cap_exhaustion() {
        assert_eq!(MAX_BLOCK_DEPTH, 32, "the 6.2 depth contract is fixed at 32");
        // Exercise the production walker with valid nested SQL, independently
        // of sqlparser's own, lower recursion budget on deeply nested input.
        let mut sql = "SELECT id FROM app.orders".to_owned();
        for depth in 0..=MAX_BLOCK_DEPTH {
            let mut parser = Parser::new(&OracleDialect {})
                .with_recursion_limit(1024)
                .try_with_sql(&sql)
                .expect("valid nested query");
            let statements = parser.parse_statements().expect("valid nested query");
            let sqlparser::ast::Statement::Query(query) = &statements[0] else {
                panic!("query");
            };
            let result = build(query);
            if depth == MAX_BLOCK_DEPTH {
                assert_eq!(result, Err(PlanMismatch::RelationPlanCapExceeded));
            } else {
                let plan = result.expect("shallower query remains representable");
                assert!(plan.blocks.len() < MAX_QUERY_BLOCKS);
                assert_eq!(plan.relations.len(), 1);
            }
            sql = format!("SELECT id FROM ({sql}) nested_{depth}");
        }
    }
}

use super::*;

#[test]
#[ignore = "requires a disposable Oracle account"]
fn cursor_closed_on_typed_catalog_read_through_official_backend() {
    use crate::{CatalogQueryId, ReadQueryProvenance};

    let id = CatalogQueryId::PlanTableCurrentObjects;
    let sql = id.spec().sql;
    let owner = std::env::var("ORACLEMCP_TEST_USER").unwrap();
    let options = OracleConnectOptions {
        connect_string: std::env::var("ORACLEMCP_TEST_DSN").unwrap(),
        username: Some(owner.clone()),
        password: Some(std::env::var("ORACLEMCP_TEST_PASSWORD").unwrap()),
        statement_cache_size: Some(50),
        ..Default::default()
    };
    let described = Arc::new(Mutex::new(Vec::new()));
    let collected = Arc::clone(&described);
    let actor = BlockingConnectionActor::spawn(
        OfficialActorResource::default,
        move |resource, command, admission| {
            let probe =
                matches!(&command, OfficialCommand::Query { sql: query, .. } if query == sql);
            let reply = execute_actor_command(resource, command, admission)?;
            if probe {
                // A built statement exposes column metadata before it is
                // executed only if the SDK found a previously parsed entry.
                // Take it out of the cache so the next phase starts cold.
                let statement = ready_connection(resource)?
                    .statement(sql)
                    .unwrap()
                    .exclude_from_cache()
                    .fetch_lobs()
                    .build()
                    .unwrap();
                collected
                    .lock()
                    .unwrap()
                    .push(statement.out_metadata().len());
            }
            Ok(reply)
        },
    )
    .unwrap();
    let connection = OfficialOracleConnection {
        options: options.clone(),
        actor: Arc::new(actor),
        wire_limits: Arc::new(Mutex::new(OfficialWireLimits::default())),
        closed: AtomicBool::new(false),
        policy_observation_pool: Default::default(),
    };
    block_on_backend(async {
        let cx = Cx::current().unwrap();
        let reply = connection
            .call(
                &cx,
                OfficialCommand::Connect {
                    options: Box::new(options),
                    timeout: None,
                },
                "official cache test connect",
            )
            .await
            .unwrap();
        assert!(matches!(reply, OfficialReply::Unit));
        let binds = [OracleBind::String(owner)];
        for provenance in [
            ReadQueryProvenance::Catalog(id),
            ReadQueryProvenance::CallerRead,
        ] {
            connection
                .query_rows_with_provenance(&cx, sql, &binds, provenance, None)
                .await
                .unwrap();
        }
        connection.close(&cx).await.unwrap();
    });
    assert_eq!(
        *described.lock().unwrap(),
        [0, 1],
        "the official cache must retain only the caller's described statement"
    );
}

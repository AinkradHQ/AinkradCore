//! Every query parameter a platform route documents is one the request gate lets through
//! (`api::v1::QUERY`): `dir` was missing, so the Files tab's every call was refused.

#[test]
fn every_query_parameter_of_the_contract_is_allowed() {
    let spec: serde_json::Value = serde_json::from_str(&crate::api::v1::spec::json()).unwrap();
    let mut missing = Vec::new();
    for (path, ops) in spec["paths"].as_object().unwrap() {
        if path.starts_with("/modules/") {
            continue;
        }
        for (method, op) in ops.as_object().unwrap() {
            for p in op["parameters"].as_array().into_iter().flatten() {
                let name = p["name"].as_str().unwrap_or_default();
                if p["in"] == "query" && !crate::api::v1::QUERY.contains(&name) {
                    missing.push(format!("{method} {path}: {name}"));
                }
            }
        }
    }
    assert!(missing.is_empty(), "refused by the gate: {missing:?}");
}

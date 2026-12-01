//! The shipped Core's modules merge into one contract. Two modules once both named a schema `RunView`, so the merged
//! catalogue panicked at its first build and every AI session's `ainkrad_search` hung until its timeout (2026-12-01).

use std::sync::Arc;

use ainkrad_core_server::module::Module;

#[test]
fn the_shipped_modules_merge_into_one_contract() {
    let modules: Vec<Arc<dyn Module>> = vec![
        Arc::new(brain_module::Brain::default()),
        Arc::new(leyline_module::Leyline),
        Arc::new(lore_module::Lore::default()),
        Arc::new(design_module::Design::default()),
    ];
    // `json_for` panics on a clash; Leyline's run is named apart from Lore's.
    let spec = ainkrad_core_server::api::v1::spec::json_for(&modules);
    assert!(spec.contains("\"CommandRunView\""));
}

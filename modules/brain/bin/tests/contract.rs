//! The shipped Core's modules merge into one contract. Brain, Lore, Leyline and Design once shared seven schema names, so
//! the merged catalogue panicked at its first build and every AI session's `ainkrad_search` hung (2026-12-01).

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
    // `json_for` panics on a clash; a module's clashing schema gets its module's name in front.
    let spec = ainkrad_core_server::api::v1::spec::json_for(&modules);
    assert!(spec.contains("\"LoreHit\""));
}

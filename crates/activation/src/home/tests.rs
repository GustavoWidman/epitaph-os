use super::*;

#[test]
fn failure_is_local() {
    let user = |name: &str, program: &str| Home {
        name: name.into(),
        unit: name.into(),
        generation: "generation".into(),
        setpriv: program.into(),
        uid: 1,
        gid: 1,
        groups: "1".into(),
        plan: "plan".into(),
        pending: "queue".into(),
    };
    let mut problems = Vec::new();
    let results = install(
        vec![
            user("missing", "/no-such-helper"),
            user("ok", "/usr/bin/true"),
            user("bad", "/usr/bin/false"),
        ],
        &mut problems,
    );
    assert!(results["ok"].1);
    assert!(!results["missing"].1 && !results["bad"].1);
    assert_eq!(problems.len(), 2);
}

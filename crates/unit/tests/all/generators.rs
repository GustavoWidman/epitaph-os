//! Which programs the directories of generators name.

use unit::generate::{programs, Found, DIRECTORIES};

fn found(files: &[(&str, Found)]) -> Vec<(String, Option<String>)> {
    let list = |directory: &str| {
        let names = files.iter().filter_map(|(path, _)| {
            let (parent, name) = path.rsplit_once('/')?;
            (parent == directory).then(|| name.to_string())
        });
        names.collect()
    };
    let look = |path: &str| {
        let file = files.iter().find(|(other, _)| *other == path);
        file.map_or(Found::Neither, |&(_, found)| found)
    };
    programs(&DIRECTORIES, &list, &look).into_iter().collect()
}

fn program(name: &str, directory: &str) -> (String, Option<String>) {
    (name.to_string(), Some(format!("{directory}/{name}")))
}

#[test]
fn the_first_directory_with_a_name_wins() {
    let [run, etc, local, usr] = DIRECTORIES;
    let files = [
        (format!("{usr}/a"), Found::Program),
        (format!("{etc}/a"), Found::Program),
        (format!("{local}/b"), Found::Program),
        (format!("{usr}/b"), Found::Mask),
        (format!("{run}/c"), Found::Mask),
        (format!("{etc}/c"), Found::Program),
    ];
    let files: Vec<_> = files
        .iter()
        .map(|(path, is)| (path.as_str(), *is))
        .collect();
    assert_eq!(
        found(&files),
        [
            program("a", etc),
            program("b", local),
            ("c".to_string(), None),
        ]
    );
}

#[test]
fn what_cannot_run_hides_nothing() {
    let [run, etc, ..] = DIRECTORIES;
    let files = [
        (format!("{run}/a"), Found::Neither),
        (format!("{etc}/a"), Found::Program),
    ];
    let files: Vec<_> = files
        .iter()
        .map(|(path, is)| (path.as_str(), *is))
        .collect();
    assert_eq!(found(&files), [program("a", etc)]);
}

#[test]
fn hidden_files_and_backups_are_passed_over() {
    let [_, etc, ..] = DIRECTORIES;
    let names = [
        ".a",
        "a~",
        "a.bak",
        "a.dpkg-new",
        "a.rpmsave",
        "lost+found",
        "a.sh",
    ];
    let files: Vec<_> = names.map(|name| format!("{etc}/{name}")).to_vec();
    let files: Vec<_> = files
        .iter()
        .map(|path| (path.as_str(), Found::Program))
        .collect();
    assert_eq!(found(&files), [program("a.sh", etc)]);
}

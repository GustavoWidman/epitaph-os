//! Whether each autofs is whole: its daemon has a pipe, and each name in it is
//! in a directory that is there.

use alloc::vec::Vec;

use super::{
    each, find, list_of, rising,
    tmpfs::{is_time, LONGEST_NAME},
    Checked,
};
use crate::{
    order::sort_by_key,
    parts::{
        Autofs, AutofsFile, AutofsFiles, AutofsNode, AutofsPlace, AutofsRequest, KernelFilesystem,
        To, AUTOFS, AUTOFS_ROOT,
    },
    section::Section,
    Error, Record, Why,
};

/// `O_ACCMODE`.
const ACCESS: u32 = 3;
/// `PATH_MAX`, with the zero at the end.
const LONGEST_LINK: usize = 4095;

pub fn check(record: &Record) -> Result<(), Error> {
    rising(&record.autofs, |own| own.filesystem)?;
    let is_autofs = |at: &KernelFilesystem| at.kind.0 == AUTOFS;
    each(&record.kernel_filesystems, |at| {
        match is_autofs(at) && find_autofs(record, at.number).is_none() {
            true => Err("an autofs without its state"),
            false => Ok(()),
        }
    })?;
    each(&record.autofs, |own| {
        let at = find(&record.kernel_filesystems, |at| at.number, own.filesystem);
        at.filter(|at| is_autofs(at)).ok_or("no such filesystem")?;
        check_autofs(record, own)
    })?;
    let of_files = |why: Why| why.of(AutofsFiles::NAME);
    check_names(record).map_err(|why| of_files(Why::Value(why)))?;
    check_once(record).map_err(of_files)
}

fn find_autofs(record: &Record, number: u32) -> Option<&Autofs> {
    find(&record.autofs, |own| own.filesystem, number)
}

fn check_autofs(record: &Record, own: &Autofs) -> Checked {
    check_place(&own.root)?;
    if own.next_inode <= AUTOFS_ROOT {
        return Err("a number that is taken");
    }
    if let Some(daemon) = &own.daemon {
        let file = find(&record.files, |file| file.number, daemon.file);
        let file = file.ok_or("no such file")?;
        if !matches!(file.to, To::Pipe(_) | To::Fifo(_)) || file.flags & ACCESS == 0 {
            return Err("a daemon without a pipe to write to");
        }
    }
    if own.daemon.is_none() && !own.requests.is_empty() {
        return Err("a request to nobody");
    }
    let tokens = || own.requests.iter().map(|request| request.token);
    if tokens().any(|token| token == 0) || !tokens().is_sorted_by(|one, next| one < next) {
        return Err("requests out of order");
    }
    let is_name = |request: &AutofsRequest| request.name.0.len() <= LONGEST_NAME;
    match own.requests.iter().all(is_name) {
        true => Ok(()),
        false => Err("no name for a request"),
    }
}

fn check_place(place: &AutofsPlace) -> Checked {
    if place.mode & !0o7777 != 0 {
        return Err("no such permissions");
    }
    let times = [&place.accessed, &place.modified, &place.changed];
    match times.into_iter().all(is_time) {
        true => Ok(()),
        false => Err("a time past its second"),
    }
}

/// All files, each with the number of its autofs.
fn all(record: &Record) -> impl Iterator<Item = (u32, &AutofsFile)> + Clone {
    let sections = record.autofs_files.iter();
    sections.flat_map(|section| section.files.iter().map(|file| (section.filesystem, file)))
}

fn check_names(record: &Record) -> Checked {
    let place = |(filesystem, file): (u32, &AutofsFile)| (filesystem, file.directory, file.place);
    if !all(record).map(place).is_sorted_by(|one, next| one < next) {
        return Err("names out of order");
    }
    for (filesystem, file) in all(record) {
        let own = find_autofs(record, filesystem).ok_or("no such filesystem")?;
        if !(AUTOFS_ROOT + 1..own.next_inode).contains(&file.inode) {
            return Err("a number that is still free");
        }
        // So all of them are below the root.
        if file.directory >= file.inode {
            return Err("a directory after what is in it");
        }
        let name = &file.name.0[..];
        let is_name = !matches!(name, b"" | b"." | b"..")
            && name.len() <= LONGEST_NAME
            && !name.iter().any(|byte| matches!(byte, 0 | b'/'));
        if !is_name {
            return Err("no such name");
        }
        if matches!(&file.node, AutofsNode::Link(to) if to.0.len() > LONGEST_LINK) {
            return Err("no such link");
        }
        check_place(&file.own)?;
    }
    Ok(())
}

/// Whether each file has a number of its own, and each name is the only one of
/// its kind in a directory that has room for it.
fn check_once(record: &Record) -> Result<(), Why> {
    let mut files: Vec<(u32, &AutofsFile)> = list_of(all(record).count())?;
    files.extend(all(record));
    let number = |&(filesystem, file): &(u32, &AutofsFile)| (filesystem, file.inode);
    sort_by_key(&mut files, number);
    if !files.is_sorted_by(|one, next| number(one) < number(next)) {
        return Err(Why::Value("a file that is there twice"));
    }
    for (filesystem, file) in all(record) {
        let next = match file.directory {
            AUTOFS_ROOT => find_autofs(record, filesystem).map(|own| own.next_place),
            directory => {
                let at = files.binary_search_by_key(&(filesystem, directory), number);
                at.ok().and_then(|at| match &files[at].1.node {
                    AutofsNode::Directory(next) => Some(*next),
                    AutofsNode::Link(_) => None,
                })
            }
        };
        let next = next.ok_or(Why::Value("no such directory"))?;
        if file.place >= next {
            return Err(Why::Value("a place that is still free"));
        }
    }
    let mut names = list_of(files.len())?;
    let name = |(filesystem, file): (u32, &'_ AutofsFile)| (filesystem, file.directory);
    names.extend(all(record).map(|at| (name(at), &at.1.name.0[..])));
    // Nor can two requests for one name be told apart.
    let mut asked = list_of(record.autofs.iter().map(|own| own.requests.len()).sum())?;
    for own in &record.autofs {
        let requests = own.requests.iter();
        asked.extend(requests.map(|request| (own.filesystem, &request.name.0[..])));
    }
    sort_by_key(&mut names, |name| *name);
    sort_by_key(&mut asked, |name| *name);
    let are_single =
        names.is_sorted_by(|one, next| one < next) && asked.is_sorted_by(|one, next| one < next);
    match are_single {
        true => Ok(()),
        false => Err(Why::Value("a name that is there twice")),
    }
}

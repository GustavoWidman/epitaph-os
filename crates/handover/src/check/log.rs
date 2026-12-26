//! Whether those that read the log are at messages that there were, and at files
//! with a place.

use super::{each, files::is_node};
use crate::{
    parts::{Log, LogMessage, LogReader},
    section::Section,
    Error, Record, Why,
};

pub fn check(record: &Record) -> Result<(), Error> {
    each(record.log.as_slice(), check_log)?;
    each(&record.log_readers, |reader| {
        is_node(record, reader.file)?;
        match &record.log {
            Some(log) if reader.next <= log.next => Ok(()),
            Some(_) => Err("a reader past the end"),
            None => Err("no log"),
        }
    })?;
    let rise = |one: &LogReader, next: &LogReader| one.file < next.file;
    match record.log_readers.is_sorted_by(rise) {
        true => Ok(()),
        false => Err(Why::Value("readers out of order").of(LogReader::NAME)),
    }
}

fn check_log(log: &Log) -> super::Checked {
    if log.messages.len() as u64 > log.next {
        return Err("more messages than there were");
    }
    if log.shown_from.max(log.read_from) > log.next {
        return Err("a reader past the end");
    }
    if log.had != 0 && log.read_from == log.next {
        return Err("a part of no message");
    }
    let is_long = |message: &LogMessage| message.text.0.len() > LogMessage::TEXT;
    match log.messages.iter().any(is_long) {
        true => Err("a message that is too long"),
        false => Ok(()),
    }
}

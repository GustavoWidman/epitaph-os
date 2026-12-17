//! Parse newline-delimited JSON from standard input and sum the value
//! field. The result matches the jq reduction in the timing driver.

//! Use the musl entry point to avoid installing guest signal handlers.
#![no_main]

use serde_json::{Deserializer, Value};

#[no_mangle]
extern "C" fn main() -> i32 {
    let input = std::io::stdin().lock();
    let mut total = 0u64;
    for row in Deserializer::from_reader(input).into_iter::<Value>() {
        total += row.unwrap()["value"].as_u64().unwrap();
    }
    println!("{total}");
    0
}

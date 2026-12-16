//! Socket-specific ephemeral port bounds and unicast interface selection.
use cases::net::{
    bind, get_int, if_index, local_addr, set_int, socket, AF_INET, AF_INET6, SOCK_DGRAM,
    SOCK_STREAM, SOL_SOCKET,
};

fn main() {
    let index = if_index("lo").to_be();
    for (family, level, option, address) in [
        (AF_INET, 0, 50, "127.0.0.1:0"),
        (AF_INET6, 41, 76, "[::1]:0"),
    ] {
        for kind in [SOCK_DGRAM, SOCK_STREAM] {
            let fd = socket(family, kind).unwrap();
            assert_eq!(get_int(&fd, level, option).unwrap(), 0);
            set_int(&fd, level, option, index).unwrap();
            assert_eq!(get_int(&fd, level, option).unwrap(), index);
            set_int(&fd, SOL_SOCKET, 5, 1).unwrap();
            assert_eq!(get_int(&fd, SOL_SOCKET, 5).unwrap(), 1);
            let range = |low: i32, high: i32| low | (high << 16);
            assert_eq!(
                set_int(&fd, 0, 51, range(45400, 45200))
                    .unwrap_err()
                    .raw_os_error(),
                Some(22)
            );
            set_int(&fd, 0, 51, range(45200, 45400)).unwrap();
            assert_eq!(get_int(&fd, 0, 51).unwrap(), range(45200, 45400));
            bind(&fd, address.parse().unwrap()).unwrap();
            assert!((45200..=45400).contains(&local_addr(&fd).unwrap().port()));
        }
    }
}

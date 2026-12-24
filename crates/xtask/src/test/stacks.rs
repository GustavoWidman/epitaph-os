//! What Epitaph says of the stacks in its kernel.

/// The least that a stack of `kind` had left, by what `lines` of the console
/// say. A stack for interrupts is told of with debug assertions alone.
pub(super) fn least_left<'a>(
    lines: impl IntoIterator<Item = &'a str>,
    kind: &str,
) -> Option<usize> {
    let start = format!("Epitaph {kind} stack bytes left=");
    let left = |line: &str| line.split_once(&start)?.1.trim().parse().ok();
    lines.into_iter().filter_map(left).min()
}

#[cfg(test)]
mod tests {
    use super::least_left;

    #[test]
    fn finds_the_least_of_a_kind() {
        let lines = [
            "[    2.000000] Epitaph large stack bytes left=19888",
            "[    9.000000] Epitaph interrupt stack bytes left=40000\r",
            "[    9.000000] Epitaph interrupt stack bytes left=39000\r",
        ];
        assert_eq!(least_left(lines, "interrupt"), Some(39000));
        assert_eq!(least_left(lines, "large"), Some(19888));
        assert_eq!(least_left(lines, "task"), None);
    }
}

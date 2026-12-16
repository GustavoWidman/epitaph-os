// standalone: Uses CARGO_BIN_NAME in overlay_tree.
//! A sequence of changes through an overlay of one lower layer, then two.

mod overlay_tree;

fn main() {
    overlay_tree::run(&["a"], 1);
    overlay_tree::run(&["a"], 2);
}

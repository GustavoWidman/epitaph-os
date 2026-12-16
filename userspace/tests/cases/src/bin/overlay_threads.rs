//! Each thread changes a tree of its own and lists a directory they all change.

mod overlay_tree;

fn main() {
    overlay_tree::run(&["a", "b", "c"], 2);
}

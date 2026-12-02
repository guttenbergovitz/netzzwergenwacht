//! Native desktop host for the Workbench.
//!
//! The host owns what a shared component must not touch: the window, and later the local
//! application service that runs the engine. All screens come from `nzw-ui`.

fn main() {
    dioxus::launch(nzw_ui::App);
}

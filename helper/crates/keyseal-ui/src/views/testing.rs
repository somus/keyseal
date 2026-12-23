//! What the windows' tests share.

use gpui_kit::test::TestWindowExt;
use gpui_kit::{AnyWindowHandle, TestAppContext, VisualTestContext};
use keyseal_core::certificate::CertificateSummary;
use keyseal_core::protocol::Kind;

use keyseal_core::doctor::{Report, Status};

use crate::bridge::{Brand, Job, Request};
use crate::views::sample::sample_report;
use crate::views::widgets::INPUT_DELAY;
use crate::views::{Windows, key_bindings};

pub(super) const DIGEST: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

pub(super) fn probe() -> Result<Report, String> {
    Ok(sample_report(Status::Ready))
}

pub(super) fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("keyseal-ui-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

pub(super) fn setup(cx: &mut TestAppContext) -> Windows {
    cx.update(|cx| {
        gpui_kit::init(cx);
        cx.bind_keys(key_bindings());
    });
    Windows::default()
}

pub(super) fn job() -> Job {
    Job {
        host: "dash.example.org".into(),
        insecure: false,
        brand: Some(Brand {
            name: "Example Trust".into(),
            icon: None,
            accent: Some(0x1f6feb),
            translucent: true,
        }),
        kind: Kind::Sign,
        claimed: true,
        title: "Lease agreement".into(),
        signer: "A. Signer".into(),
        documents: vec!["Lease agreement".into()],
    }
}

/// Runs `future`, which opens a window, to its end.
pub(super) fn block<R>(future: impl Future<Output = R>, cx: &TestAppContext) -> R {
    cx.foreground_executor().block_test(future)
}

pub(super) fn request(windows: &mut Windows, request: Request, cx: &TestAppContext) {
    block(windows.handle(request, &mut cx.to_async()), cx)
}

pub(super) fn open_windows(cx: &mut TestAppContext) -> Vec<AnyWindowHandle> {
    cx.update(|cx| cx.windows())
}

/// The accessibility tree `window` hands to a screen reader, as JSON.
pub(super) fn accessibility_tree(window: AnyWindowHandle, cx: &TestAppContext) -> String {
    let mut window = VisualTestContext::from_window(window, cx);
    window.simulate_accessibility_activation();
    window.update(|window, cx| {
        window.render_frame(cx);
        window.debug_a11y_tree_json().expect("accessibility tree")
    })
}

/// Whether a screen reader reads out `text` in `tree`, exactly once.
pub(super) fn reads_out(tree: &str, text: &str) -> bool {
    tree.matches(&format!("\"value\": \"{text}\"")).count() == 1
}

/// Lets [`INPUT_DELAY`] pass, after which confirming buttons respond.
pub(super) fn pass_input_delay(cx: &mut TestAppContext) {
    cx.executor().advance_clock(INPUT_DELAY);
    cx.run_until_parked();
}

/// A certificate named `name` from the same issuer as every other.
pub(super) fn certificate(name: &str) -> CertificateSummary {
    CertificateSummary {
        name: name.into(),
        issuer: "Verasys Sub CA 2022".into(),
        valid_until: "12 March 2027".into(),
        serial_end: "4F A1 9C".into(),
    }
}

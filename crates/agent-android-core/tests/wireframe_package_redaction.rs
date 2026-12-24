#![forbid(unsafe_code)]

use std::sync::Arc;

use agent_android_core::{AndroidClient, MockAndroidBackend, ObserveOptions};

/// Observe a one-text screen of `package` as a wireframe and return the inline PNG (base64).
async fn wireframe_of(package: &str, label: &str) -> String {
    let runtime = tempfile::tempdir().unwrap();
    let mock = Arc::new(MockAndroidBackend::new());
    // No resource id, as Jetpack Compose reports most texts: only `package` names the app.
    mock.state.lock().unwrap().custom_ax_xml = Some(format!(
        r#"<hierarchy rotation="0"><node index="0" text="{label}" resource-id="" class="android.widget.TextView" package="{package}" content-desc="" clickable="true" enabled="true" password="false" bounds="[40,300][1000,420]" /></hierarchy>"#
    ));
    let client = AndroidClient::with_backend(
        mock,
        None,
        false,
        false,
        false,
        None,
        runtime.path().to_path_buf(),
    );
    let (observation, image) = client
        .observe(&ObserveOptions {
            elements_mode: Some("ax".into()),
            wireframe: true,
            include_image: true,
            image_format: Some("png".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(observation["wireframe_synthesized"], true);
    assert_eq!(observation["elements"][0]["package"], package);
    image.unwrap().data
}

#[tokio::test]
async fn observed_wireframe_hides_labels_of_credential_apps_only() {
    let vault = "com.onepassword.android";
    assert_eq!(
        wireframe_of(vault, "Amazon").await,
        wireframe_of(vault, "Netflix").await,
        "the wireframe of a password manager must not depend on its labels"
    );

    for ordinary in ["com.coupang.mobile", "org.thoughtcrime.securesms"] {
        assert_ne!(
            wireframe_of(ordinary, "Amazon").await,
            wireframe_of(ordinary, "Netflix").await,
            "{ordinary}: labels must stay readable"
        );
    }
}

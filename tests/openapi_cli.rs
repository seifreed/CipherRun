use std::process::Command;

#[test]
fn openapi_binary_writes_valid_schema_json() {
    let output = Command::new(env!("CARGO_BIN_EXE_cipherrun-openapi"))
        .output()
        .expect("OpenAPI binary should start");

    assert!(output.status.success());
    let schema: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("binary should write valid JSON");
    assert!(schema["openapi"].is_string());
    assert!(schema["paths"].is_object());

    // Every operation with a JSON request body documents fieldValidation.
    let mut checked = 0;
    for (path, item) in schema["paths"].as_object().unwrap() {
        for (method, operation) in item.as_object().unwrap() {
            if operation.get("requestBody").is_none() {
                continue;
            }
            checked += 1;
            let documented = operation["parameters"].as_array().is_some_and(|params| {
                params
                    .iter()
                    .any(|param| param["name"] == "fieldValidation" && param["in"] == "query")
            });
            assert!(
                documented,
                "{method} {path} lacks the fieldValidation parameter"
            );
        }
    }
    assert!(
        checked >= 5,
        "expected the JSON body operations, saw {checked}"
    );
}

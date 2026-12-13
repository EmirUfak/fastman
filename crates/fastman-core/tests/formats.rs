use fastman_core::{
    ApiRequest, Auth, Environment, Folder, HttpBody, KeyValue, MultipartPart, MultipartValue,
    Project, ProjectStore, RequestChain, SecretRef, export, import, openapi,
};
use serde_json::{Value, json};

#[test]
fn postman_round_trip_preserves_supported_fields_and_template_auth_after_reload() {
    let mut project = Project::new("Example");
    project
        .variables
        .insert("origin".into(), "https://api.example.test".into());
    project.secret_variables.insert(
        "credential".into(),
        SecretRef::Env {
            var: "LOCAL_CREDENTIAL".into(),
        },
    );

    let mut request = ApiRequest::new(
        "PURGE",
        "Purge item",
        "{{origin}}/items/:id?q=%2F&q=%2F#fragment",
    );
    request.params.push(KeyValue::new("q", "/"));
    request.params.push(KeyValue {
        enabled: false,
        ..KeyValue::new("off", "{{value}}")
    });
    request.path_params.push(KeyValue::new("id", "{{itemId}}"));
    request.headers.push(KeyValue {
        enabled: false,
        ..KeyValue::new("X-Label", "{{value}}")
    });
    request.auth = Auth::Basic {
        username: "{{credential}}".into(),
        password: "{{password}}".into(),
    };
    request.body = HttpBody::Json(r#"{"id":"{{itemId}}"}"#.into());

    let mut inner = Folder::new("Inner");
    inner.requests.push(request.clone());
    let mut outer = Folder::new("Outer");
    outer.folders.push(inner);
    project.collections[0].folders.push(outer);
    let bodies = [
        HttpBody::None,
        HttpBody::Text("plain {{label}}\ntext".into()),
        HttpBody::FormUrlEncoded(vec![KeyValue {
            enabled: false,
            ..KeyValue::new("tag", "{{label}}")
        }]),
        HttpBody::Multipart(vec![MultipartPart {
            name: "part".into(),
            content_type: Some("text/plain".into()),
            value: MultipartValue::Text {
                text: "{{label}}".into(),
            },
        }]),
    ];
    for (i, body) in bodies.into_iter().enumerate() {
        let mut entry = ApiRequest::new("POST", i.to_string(), "https://example.test");
        entry.body = body;
        entry.auth = match i {
            0 => Auth::None,
            1 => Auth::Bearer {
                token: "{{credential}}".into(),
            },
            2 => Auth::ApiKeyHeader {
                name: "X-Custom".into(),
                value: "{{credential}}".into(),
            },
            _ => Auth::ApiKeyQuery {
                name: "custom".into(),
                value: "{{credential}}".into(),
            },
        };
        project.collections[0].requests.push(entry);
    }
    let exported = export::postman(&project, &project.collections[0].id).unwrap();
    assert!(!exported.json.contains("LOCAL_CREDENTIAL"));
    let imported = import::postman(&exported.json).unwrap();
    assert_eq!(imported.requests_imported, 5);
    assert!(imported.sensitive_fields.is_empty());
    assert_eq!(imported.project.variables, project.variables);
    let temp = tempfile::tempdir().unwrap();
    let store = ProjectStore::at(temp.path());
    store.save_new(&imported.project).unwrap();
    let reloaded = store.load(&imported.project.id).unwrap();
    let collection = &reloaded.collections[0];
    let nested = &collection.folders[0].folders[0];
    assert_eq!(collection.folders[0].name, "Outer");
    assert_eq!(nested.name, "Inner");
    let check = |after: &ApiRequest, before: &ApiRequest| {
        assert_eq!(after.name, before.name);
        assert_eq!(after.method, before.method);
        assert_eq!(after.url, before.url);
        assert_eq!(after.params, before.params);
        assert_eq!(after.path_params, before.path_params);
        assert_eq!(after.headers, before.headers);
        assert_eq!(after.body, before.body);
        assert_eq!(after.auth, before.auth);
    };
    check(&nested.requests[0], &request);
    for (after, before) in collection
        .requests
        .iter()
        .zip(&project.collections[0].requests)
    {
        check(after, before);
    }
}

#[test]
fn postman_v20_inherits_auth_and_warns_about_scripts_protocols_and_files() {
    let doc = json!({
        "info": {"name":"Legacy","schema":"https://schema.getpostman.com/json/collection/v2.0.0/collection.json"},
        "variable": [{"key":"credentials","value":"legacy-var-canary"}, {"id":"region","value":"east"}],
        "auth": {"type":"bearer","bearer":{"token":"{{credentials}}"}},
        "event": [{"script":{"exec":["throw 'do not run'"]}}],
        "item": [{"name":"Folder","item":[
            {"name":"Read","request":{"url":{"protocol":"https","host":["example","test"],"path":["v1",":id"],"variable":[{"key":"id","value":5}], "query":[{"key":"page","value":2}]},"header":"Accept: application/json"}},
            {"name":"Older string request","request":"https://example.test"},
            {"name":"Disabled","request":{"url":{"raw":"https://example.test/?a=raw#frag","query":[{"key":"a","value":"structured","disabled":true}]}}},
            {"name":"Unsupported","request":{"url":"ftp://example.test"}},
            {"name":"Upload","request":{"auth":{"type":"noauth"},"method":"POST","url":"https://example.test",
                "body":{"mode":"formdata","formdata":[{"key":"note","value":"hello"},{"key":"file","type":"file","src":"/tmp/file-canary"}]}}}
        ]}]
    });
    let report = import::postman(&doc.to_string()).unwrap();
    assert_eq!(report.requests_imported, 4);
    let requests = &report.project.collections[0].folders[0].requests;
    assert_eq!(requests[0].url, "https://example.test/v1/:id");
    assert_eq!(requests[0].params, [KeyValue::new("page", "2")]);
    assert_eq!(requests[0].path_params, [KeyValue::new("id", "5")]);
    assert_eq!(
        requests[0].headers,
        [KeyValue::new("Accept", "application/json")]
    );
    assert_eq!(
        requests[1].auth,
        Auth::Bearer {
            token: "{{credentials}}".into()
        }
    );
    assert_eq!(requests[2].url, "https://example.test/#frag");
    assert_eq!(
        requests[2].params,
        [KeyValue {
            enabled: false,
            ..KeyValue::new("a", "structured")
        }]
    );
    assert_eq!(requests[3].auth, Auth::None);
    assert!(matches!(&requests[3].body, HttpBody::Multipart(parts) if parts.len() == 1));
    assert_eq!(report.project.variables["region"], "east");
    assert!(report.project.secret_variables.contains_key("credentials"));
    let warnings = report.warnings.join("\n");
    for expected in [
        "Collection scripts not imported",
        "protocol",
        "file-backed",
        "Credential variable",
    ] {
        assert!(warnings.contains(expected), "{warnings}");
    }
    let serialized = serde_json::to_string(&report.project).unwrap();
    assert!(!serialized.contains("legacy-var-canary"));
    assert!(!serialized.contains("file-canary"));
}

#[test]
fn export_omits_literal_credentials_file_metadata_environments_and_chains() {
    let mut project = Project::new("Safe Export");
    project
        .variables
        .insert("password".into(), "password-canary".into());
    project
        .variables
        .insert("alias".into(), "alias-canary".into());
    project.secret_variables.insert(
        "unused_credential".into(),
        SecretRef::Env {
            var: "LOCAL_ONLY_CANARY".into(),
        },
    );
    let mut env = Environment::new("Production");
    env.variables
        .insert("name".into(), "environment-canary".into());
    project.environments.push(env);
    project.chains.push(RequestChain::new("chain-canary"));
    let mut req = ApiRequest::new(
        "POST",
        "Safe",
        "https://user:url-canary@example.test/?custom=query-canary",
    );
    req.auth = Auth::ApiKeyQuery {
        name: "custom".into(),
        value: "auth-canary".into(),
    };
    req.headers
        .push(KeyValue::new("Authorization", "Bearer {{alias}}"));
    req.headers.push(KeyValue::new("Cookie", "cookie-canary"));
    req.body =
        HttpBody::Text(r#"{"credentials":{"data":["body-canary"]},"password":567890}"#.into());
    let mut file = ApiRequest::new("POST", "File", "https://example.test");
    file.body =
        serde_json::from_value(json!({"kind":"file","value":{"name":"file-canary","length":7}}))
            .unwrap();
    project.collections[0].requests.extend([req, file]);
    let report = export::postman(&project, &project.collections[0].id).unwrap();
    assert!(!report.json.contains("-canary"));
    assert!(!report.json.contains("LOCAL_ONLY_CANARY"));
    assert!(!report.json.contains("567890"));
    let warnings = report.warnings.join("\n");
    for expected in [
        "File",
        "chains",
        "Environment",
        "Literal auth",
        "Credential variable",
    ] {
        assert!(warnings.contains(expected), "{warnings}");
    }
    assert!(
        !serde_json::to_string(&project)
            .unwrap()
            .contains("auth-canary")
    );
    let imported = import::postman(&report.json).unwrap();
    assert!(imported.project.secret_variables.contains_key("alias"));
    assert!(
        imported
            .project
            .secret_variables
            .contains_key("unused_credential")
    );
    let json: Value = serde_json::from_str(&report.json).unwrap();
    assert!(
        json["variable"]
            .as_array()
            .unwrap()
            .iter()
            .all(|v| v["type"] == "string")
    );
    assert!(imported.project.chains.is_empty());
}

#[test]
fn openapi_yaml_resolves_local_refs_and_redacts_credentials_deterministically() {
    let yaml = include_str!("fixtures/inventory.openapi.yaml");
    let report = openapi::import(yaml).unwrap();
    let repeated = openapi::import(&format!("# ignored comment\n{yaml}")).unwrap();
    let project = &report.project;
    assert_eq!(
        serde_json::to_value(project).unwrap(),
        serde_json::to_value(repeated.project).unwrap()
    );
    assert_eq!(report.warnings, repeated.warnings);
    assert_eq!(report.requests_imported, 2);
    let requests = &project.collections[0].requests;
    assert_eq!(requests[0].name, "updateItem");
    assert!(requests[0].url.ends_with(".example.test/api/items/:id"));
    assert_eq!(requests[0].path_params, [KeyValue::new("id", "42")]);
    assert_eq!(requests[0].params, [KeyValue::new("view", "full")]);
    assert!(matches!(&requests[0].auth, Auth::ApiKeyHeader { name, .. } if name == "X-Inventory"));
    let HttpBody::Json(raw) = &requests[0].body else {
        panic!("expected JSON");
    };
    assert_eq!(
        serde_json::from_str::<Value>(raw).unwrap(),
        json!({"access_token":null,"name":"chair","password":null})
    );
    assert_eq!(requests[1].name, "GET /z");
    assert_eq!(requests[1].url, "{{baseUrl}}/relative/z");
    assert_eq!(requests[1].auth, Auth::None);
    assert!(project.variables.values().any(|value| value == "demo"));
    let json = serde_json::to_string(project).unwrap();
    assert!(!json.contains("-canary"));
    assert!(!json.contains("1234567"));
    let warnings = report.warnings.join("\n");
    for warning in [
        "Additional servers",
        "External example not fetched",
        "extensions",
        "Credential",
    ] {
        assert!(warnings.contains(warning), "{warnings}");
    }
}

#[test]
fn openapi_json_imports_30_form_schema_and_basic_auth() {
    let input = include_str!("fixtures/session.openapi.json");
    let report = openapi::import(input).unwrap();
    let mut reordered = serde_json::from_str::<Value>(input).unwrap();
    reordered.sort_all_objects();
    let repeat = openapi::import(&reordered.to_string()).unwrap();
    assert_eq!(report.project.id, repeat.project.id);
    let request = &report.project.collections[0].requests[0];
    assert!(matches!(&request.auth, Auth::Basic { .. }));
    assert_eq!(
        request.body,
        HttpBody::FormUrlEncoded(vec![KeyValue::new("label", "demo")])
    );
}

#[test]
fn format_imports_reject_oversize_malformed_and_unsafe_references() {
    let oversized = " ".repeat(import::MAX_IMPORT_BYTES + 1);
    assert!(
        openapi::import(&oversized)
            .unwrap_err()
            .to_string()
            .contains("size")
    );
    assert!(
        import::postman(&oversized)
            .unwrap_err()
            .to_string()
            .contains("size")
    );
    assert!(import::postman("{").is_err());
    assert!(openapi::import("openapi: 3.1.0\npaths: [\\na").is_err());
    assert!(openapi::import(r#"{"openapi":"3.1.0",}"#).is_err());
    assert!(openapi::import("openapi: 3.1.0\npaths: &loop {key: *loop}").is_err());
    assert!(openapi::import("openapi: 3.1.0\n---\nopenapi: 3.1.0").is_err());

    for (reference, message) in [
        ("https://unreachable.example.test/openapi.json", "External"),
        ("../../elsewhere.json#/scheme", "External"),
        ("#/components/../paths", "Traversal"),
        ("#/components/%2e%2e/paths", "Traversal"),
        ("#/components/%252e%252e/paths", "Traversal"),
        ("#/missing", "Unresolved"),
        ("#/paths/~1items", "Cyclic"),
    ] {
        let spec = json!({"openapi":"3.1.0","paths":{"/items":{"$ref":reference}}});
        let error = openapi::import(&spec.to_string()).unwrap_err().to_string();
        assert!(error.contains(message), "{reference}: {error}");
    }
    let mut components = serde_json::Map::new();
    for index in 0..40 {
        components.insert(
            index.to_string(),
            json!({"$ref": format!("#/components/{}", index + 1)}),
        );
    }
    components.insert("40".into(), json!({}));
    let spec = json!({"openapi":"3.1.0","components":components,"paths":{"/items":{"$ref":"#/components/0"}}});
    assert!(
        openapi::import(&spec.to_string())
            .unwrap_err()
            .to_string()
            .contains("nesting")
    );

    let spec = json!({
        "openapi": "3.1.0",
        "components": {"body": "x".repeat(1024 * 1024)},
        "paths": {
            "/items": {
                "post": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": (0..20)
                                        .map(|i| (format!("f{i}"), json!({"$ref": "#/components/body"})))
                                        .collect::<serde_json::Map<_, _>>()
                                }
                            }
                        }
                    }
                }
            }
        }
    });
    assert!(
        openapi::import(&spec.to_string())
            .unwrap_err()
            .to_string()
            .contains("size")
    );
}

#[test]
fn postman_export_protects_cross_collection_secrets_and_schemeless_userinfo() {
    let mut project = Project::new("Multi");
    project
        .variables
        .insert("alias".into(), "cross-collection-canary".into());
    let mut secret_req = ApiRequest::new("GET", "Auth", "https://api.example.test/private");
    secret_req.auth = Auth::Bearer {
        token: "{{alias}}".into(),
    };
    project.collections[0].requests.push(secret_req);

    let mut second = fastman_core::Collection::new("Public");
    second.requests.push(ApiRequest::new(
        "GET",
        "Schemeless",
        "{{user}}:userinfo-canary@example.test/items",
    ));
    let second_id = second.id.clone();
    project.collections.push(second);

    let exported = export::postman(&project, &second_id).unwrap();
    assert!(!exported.json.contains("cross-collection-canary"));
    assert!(!exported.json.contains("userinfo-canary"));
}

#[test]
fn openapi_ignores_recursive_response_schemas_and_handles_31_types_charset_and_empty_multipart() {
    let spec = json!({
        "openapi": "3.1.0",
        "info": {"title": "Edge API"},
        "components": {
            "schemas": {
                "TreeNode": {
                    "type": "object",
                    "properties": {
                        "children": {
                            "type": "array",
                            "items": {"$ref": "#/components/schemas/TreeNode"}
                        }
                    }
                }
            }
        },
        "paths": {
            "/nodes": {
                "post": {
                    "operationId": "createNode",
                    "requestBody": {
                        "content": {
                            "application/json; charset=utf-8": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "label": {"type": ["string", "null"]},
                                        "$ref": {"type": "string"}
                                    }
                                }
                            }
                        }
                    },
                    "responses": {
                        "200": {
                            "description": "ok",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/TreeNode"}
                                }
                            }
                        }
                    }
                }
            },
            "/upload": {
                "post": {
                    "operationId": "uploadOnlyBinary",
                    "requestBody": {
                        "content": {
                            "multipart/form-data": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "file": {"type": "string", "format": "binary"}
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    });
    let report = openapi::import(&spec.to_string()).unwrap();
    assert_eq!(report.requests_imported, 2);
    let create = &report.project.collections[0].requests[0];
    let HttpBody::Json(raw) = &create.body else {
        panic!("expected JSON body for application/json; charset=utf-8");
    };
    assert_eq!(
        serde_json::from_str::<Value>(raw).unwrap(),
        json!({"$ref": "", "label": ""})
    );
    let upload = &report.project.collections[0].requests[1];
    assert_eq!(upload.body, HttpBody::None);
}

#[test]
fn postman_import_handles_empty_raw_url_empty_port_hash_and_formdata_edge_cases() {
    let doc = json!({
        "info": {"name": "Edge", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
        "item": [
            {
                "name": "Fallback",
                "request": {
                    "method": "POST",
                    "url": {"raw": "", "protocol": "https", "host": ["api", "example", "test"], "port": "", "path": ["v1"], "hash": ""},
                    "body": {"mode": "formdata", "formdata": [{"key": "count", "type": "text", "value": 42}]}
                }
            },
            {
                "name": "EmptyForm",
                "request": {
                    "method": "POST",
                    "url": "https://api.example.test/empty",
                    "body": {"mode": "formdata", "formdata": []}
                }
            }
        ]
    });
    let report = import::postman(&doc.to_string()).unwrap();
    assert_eq!(report.requests_imported, 2);
    let requests = &report.project.collections[0].requests;
    assert_eq!(requests[0].url, "https://api.example.test/v1");
    assert_eq!(
        requests[0].body,
        HttpBody::Multipart(vec![MultipartPart {
            name: "count".into(),
            content_type: None,
            value: MultipartValue::Text { text: "42".into() },
        }])
    );
    assert_eq!(requests[1].body, HttpBody::None);

    // Explicit `"auth": {"kind": "none"}` deserializes cleanly on ApiRequest.
    let explicit_none: ApiRequest = serde_json::from_value(json!({
        "id": "r1",
        "name": "None auth",
        "method": "GET",
        "url": "https://api.example.test",
        "auth": {"kind": "none"}
    }))
    .unwrap();
    assert_eq!(explicit_none.auth, Auth::None);
}

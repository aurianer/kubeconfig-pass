//! Reads a kubeconfig, extracts user credentials and produces the public (secret-free) copy.

use yaml_rust2::yaml::Hash;
use yaml_rust2::{Yaml, YamlEmitter, YamlLoader};
use zeroize::Zeroizing;

use crate::encode::{base64_decode, json_escape_into};

/// Inline secrets that kubectl's credential plugin interface can deliver.
const CONVERTIBLE: [&str; 2] = ["token", "client-key-data"];
/// Non-secret settings that stay on a converted user.
const CARRIED_OVER: [&str; 4] = ["as", "as-groups", "as-uid", "as-user-extra"];
/// Other user settings known to hold no secret. Anything not listed is refused.
const HARMLESS: [&str; 5] = [
    "exec",
    "client-certificate",
    "client-key",
    "tokenFile",
    "client-certificate-data",
];

pub struct Credential {
    pub user: String,
    /// Members of the ExecCredential "status" object, as JSON without the braces.
    pub fragment: Zeroizing<Vec<u8>>,
}

fn key(name: &str) -> Yaml {
    Yaml::String(name.to_string())
}

fn load(text: &str) -> Result<Yaml, String> {
    let docs = YamlLoader::load_from_str(text).map_err(|e| format!("invalid kubeconfig: {e}"))?;
    match docs.into_iter().next() {
        Some(doc @ Yaml::Hash(_)) => Ok(doc),
        _ => Err("invalid kubeconfig: expected a mapping at the top level".into()),
    }
}

fn scalar(user: &Hash, name: &str) -> Option<String> {
    match user.get(&key(name))? {
        Yaml::String(s) | Yaml::Real(s) => Some(s.clone()),
        Yaml::Integer(i) => Some(i.to_string()),
        _ => None,
    }
}

/// Ok(true) when the user has inline secrets to convert, Ok(false) when it has none.
/// Err names a setting that might be a secret and cannot go through a credential plugin.
fn classify(user: &Hash) -> Result<bool, String> {
    let mut convert = false;
    for name in user.keys() {
        let name = name.as_str().ok_or("non-text setting name")?;
        if CONVERTIBLE.contains(&name) {
            convert = true;
        } else if !HARMLESS.contains(&name) && !CARRIED_OVER.contains(&name) {
            return Err(name.to_string());
        }
    }
    Ok(convert)
}

fn push_member(out: &mut Vec<u8>, name: &str, value: &[u8]) -> Result<(), String> {
    let text = std::str::from_utf8(value).map_err(|_| format!("{name} is not valid text"))?;
    if !out.is_empty() {
        out.push(b',');
    }
    out.extend_from_slice(format!("\"{name}\":\"").as_bytes());
    json_escape_into(out, text);
    out.push(b'"');
    Ok(())
}

fn fragment(user: &Hash) -> Result<Zeroizing<Vec<u8>>, String> {
    let token = scalar(user, "token").map(Zeroizing::new);
    let key_data = scalar(user, "client-key-data").map(Zeroizing::new);
    let cert_data = scalar(user, "client-certificate-data");
    let size = [token.as_deref(), key_data.as_deref(), cert_data.as_ref()]
        .iter()
        .map(|field| field.map_or(0, String::len))
        .sum::<usize>();
    // Sized up front so the secret is not left behind in reallocated buffers.
    let mut out = Zeroizing::new(Vec::with_capacity(size * 2 + 128));
    if let Some(token) = &token {
        push_member(&mut out, "token", token.as_bytes())?;
    }
    if let Some(key_data) = &key_data {
        let cert_data =
            cert_data.ok_or("client-key-data needs client-certificate-data next to it")?;
        push_member(
            &mut out,
            "clientCertificateData",
            &base64_decode(&cert_data)?,
        )?;
        push_member(&mut out, "clientKeyData", &base64_decode(key_data)?)?;
    }
    Ok(out)
}

/// Extracts the credentials of every user that has inline secrets.
pub fn credentials(text: &str) -> Result<Vec<Credential>, String> {
    let doc = load(text)?;
    let mut found = Vec::new();
    for item in doc["users"].as_vec().map_or(&[][..], Vec::as_slice) {
        let (Some(name), Some(user)) = (item["name"].as_str(), item["user"].as_hash()) else {
            continue;
        };
        if classify(user) == Ok(true) {
            let fragment = fragment(user).map_err(|e| format!("user '{name}': {e}"))?;
            found.push(Credential {
                user: name.to_string(),
                fragment,
            });
        }
    }
    Ok(found)
}

fn exec_user(old: &Hash, entry: &str, name: &str) -> Hash {
    let mut exec = Hash::new();
    exec.insert(key("apiVersion"), key("client.authentication.k8s.io/v1"));
    exec.insert(key("command"), key("kpass"));
    exec.insert(
        key("args"),
        Yaml::Array(vec![key("credential"), key(entry), key(name)]),
    );
    exec.insert(key("interactiveMode"), key("IfAvailable"));
    let mut user = Hash::new();
    for name in CARRIED_OVER {
        if let Some(value) = old.get(&key(name)) {
            user.insert(key(name), value.clone());
        }
    }
    user.insert(key("exec"), Yaml::Hash(exec));
    user
}

/// Returns the kubeconfig with inline secrets replaced by calls to `kpass credential`.
/// Refuses to produce anything if a setting that may be secret cannot be converted.
pub fn pubconfig(text: &str, entry: &str) -> Result<String, String> {
    let mut doc = load(text)?;
    let mut secrets = Vec::new();
    if let Some(Yaml::Array(users)) = doc
        .as_mut_hash()
        .and_then(|root| root.get_mut(&key("users")))
    {
        for item in users {
            let name = item["name"].as_str().unwrap_or_default().to_string();
            let Some(Yaml::Hash(user)) = item
                .as_mut_hash()
                .and_then(|item| item.get_mut(&key("user")))
            else {
                continue;
            };
            let convert = classify(user).map_err(|setting| {
                format!("user '{name}' has setting '{setting}', which kpass cannot protect")
            })?;
            if convert {
                secrets.extend(CONVERTIBLE.iter().filter_map(|field| scalar(user, field)));
                *user = exec_user(user, entry, &name);
            }
        }
    }
    let mut out = format!("# Generated by 'kpass pubconfig {entry}'. Contains no secrets.\n");
    YamlEmitter::new(&mut out)
        .dump(&doc)
        .map_err(|e| format!("cannot write kubeconfig: {e}"))?;
    out.push('\n');
    if secrets
        .iter()
        .any(|secret| !secret.is_empty() && out.contains(secret.as_str()))
    {
        return Err("internal error: a secret survived conversion; nothing was written".into());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONFIG: &str = r#"
apiVersion: v1
kind: Config
current-context: prod
clusters:
- name: prod
  cluster:
    server: https://k8s.example.org:6443
    certificate-authority-data: Q0EtREFUQQ==
contexts:
- name: prod
  context: {cluster: prod, user: alice}
users:
- name: alice
  user:
    token: "tok-abc\"123"
    as: admin
- name: bob
  user:
    client-certificate-data: Q0VSVApMSU5FMgo=
    client-key-data: S0VZLVNFQ1JFVAo=
- name: carol
  user:
    exec: {apiVersion: client.authentication.k8s.io/v1, command: other-plugin}
"#;

    fn text(credential: &Credential) -> &str {
        std::str::from_utf8(&credential.fragment).unwrap()
    }

    #[test]
    fn extracts_tokens_and_client_certificates() {
        let found = credentials(CONFIG).unwrap();
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].user, "alice");
        assert_eq!(text(&found[0]), r#""token":"tok-abc\"123""#);
        assert_eq!(found[1].user, "bob");
        assert_eq!(
            text(&found[1]),
            r#""clientCertificateData":"CERT\nLINE2\n","clientKeyData":"KEY-SECRET\n""#
        );
    }

    #[test]
    fn pubconfig_has_no_secrets_and_calls_kpass() {
        let out = pubconfig(CONFIG, "work/prod").unwrap();
        for secret in ["tok-abc", "S0VZLVNFQ1JFVAo="] {
            assert!(!out.contains(secret), "{out}");
        }
        let doc = load(&out).unwrap();
        let alice = &doc["users"][0]["user"];
        assert_eq!(alice["as"].as_str(), Some("admin"));
        assert_eq!(alice["exec"]["command"].as_str(), Some("kpass"));
        let args: Vec<_> = alice["exec"]["args"].as_vec().unwrap().iter().collect();
        assert_eq!(args, [&key("credential"), &key("work/prod"), &key("alice")]);
        assert!(doc["users"][1]["user"]["client-certificate-data"].is_badvalue());
        assert_eq!(
            doc["users"][2]["user"]["exec"]["command"].as_str(),
            Some("other-plugin")
        );
        assert_eq!(
            doc["clusters"][0]["cluster"]["server"].as_str(),
            Some("https://k8s.example.org:6443")
        );
        assert_eq!(doc["current-context"].as_str(), Some("prod"));
    }

    #[test]
    fn pubconfig_refuses_settings_it_cannot_protect() {
        for setting in [
            "password: hunter2",
            "auth-provider: {name: oidc}",
            "mystery: 1",
        ] {
            let config = format!("users:\n- name: dave\n  user:\n    {setting}\n");
            let error = pubconfig(&config, "e").unwrap_err();
            assert!(error.contains("dave"), "{error}");
        }
    }

    #[test]
    fn key_without_certificate_is_an_error() {
        let config = "users:\n- name: eve\n  user:\n    client-key-data: S0VZ\n";
        assert!(credentials(config).err().unwrap().contains("eve"));
    }

    #[test]
    fn rejects_text_that_is_not_a_kubeconfig() {
        assert!(credentials("- just\n- a list\n").is_err());
        assert!(pubconfig("", "e").is_err());
    }
}

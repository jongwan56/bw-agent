use super::*;
use bw_agent_core::{base_domain, generate_password};
use url::Url;

#[derive(Args)]
pub struct Filter {
    #[arg(long)]
    url: Option<String>,
    #[arg(long)]
    search: Option<String>,
    #[arg(long, value_enum, default_value = "all")]
    r#type: Kind,
    #[arg(long)]
    org: Option<String>,
    #[arg(long)]
    collection: Vec<String>,
    #[arg(long, conflicts_with = "no_sync")]
    sync: bool,
    #[arg(long)]
    no_sync: bool,
}
#[derive(ValueEnum, Clone, Copy)]
enum Kind {
    Login,
    Note,
    All,
}
#[derive(Subcommand)]
pub enum Identity {
    Get {
        /// Print the named sensitive field in clear text. Avoid in agent transcripts.
        #[arg(long, conflicts_with = "paths")]
        sensitive: Option<String>,
        paths: Vec<String>,
    },
    Set,
}
pub fn arr(v: &V) -> &[V] {
    v.as_array().map(Vec::as_slice).unwrap_or_default()
}
pub fn field_value<'a>(item: &'a V, name: &str) -> Result<&'a str> {
    let mut matches = arr(&item["fields"]).iter().filter(|f| f["name"] == name);
    let field = matches.next().context("Missing custom field")?;
    ensure!(matches.next().is_none(), "Ambiguous stored field name");
    field["value"]
        .as_str()
        .context("Missing custom field value")
}
fn text(v: &V) -> &str {
    v.as_str().unwrap_or("")
}
fn present(v: &V) -> bool {
    !text(v).is_empty()
}
fn project(v: &V, keys: &[&str]) -> V {
    let mut o = json!({});
    for k in keys {
        if let Some(x) = v.get(*k) {
            o[k] = x.clone()
        }
    }
    o
}
fn name<'a>(rows: &'a [V], id: &V) -> Option<&'a V> {
    rows.iter().find(|x| x["id"] == *id).map(|x| &x["name"])
}
fn resolve(rows: &[V], key: &str, scope: &V) -> Result<V> {
    lookup(rows, key, scope, false)
}
fn lookup(rows: &[V], key: &str, scope: &V, id_only: bool) -> Result<V> {
    let iter = rows
        .iter()
        .filter(|x| scope.is_null() || x["organizationId"] == *scope);
    if let Some(row) = iter
        .clone()
        .find(|x| text(&x["id"]).eq_ignore_ascii_case(key))
    {
        return Ok(row["id"].clone());
    }
    ensure!(
        !id_only,
        "Organization or collection ID not found in the selected scope"
    );
    let mut matches = iter.filter(|x| text(&x["name"]).to_lowercase() == key.trim().to_lowercase());
    let row = matches
        .next()
        .context("Organization or collection not found")?;
    ensure!(matches.next().is_none(), "Ambiguous name, specify an ID");
    ensure!(present(&row["id"]), "Missing organization or collection ID");
    Ok(row["id"].clone())
}
fn scope(rows: &[V], key: Option<&str>) -> Result<V> {
    key.map(|s| resolve(rows, s, &V::Null))
        .transpose()
        .map(Option::unwrap_or_default)
}
pub fn orgs(v: &Vault) -> Result<V> {
    Ok(V::Array(
        v.rows("organizations")?
            .iter()
            .map(|o| project(o, &["id", "name", "status", "type", "enabled"]))
            .collect(),
    ))
}
pub fn collections(v: &Vault, key: Option<String>) -> Result<V> {
    let orgs = v.rows("organizations")?;
    let id = scope(&orgs, key.as_deref())?;
    let rows = v.rows("collections")?;
    let output = rows
        .iter()
        .filter(|c| id.is_null() || c["organizationId"] == id)
        .map(|c| {
            json!({
                "name": c["name"], "id": c["id"], "organizationId": c["organizationId"],
                "organizationName": name(&orgs, &c["organizationId"]),
                "readOnly": c["readOnly"].as_bool(), "hidePasswords": c["hidePasswords"].as_bool(),
            })
        })
        .collect();
    Ok(V::Array(output))
}
fn parse(s: &str) -> Option<Url> {
    Url::parse(s)
        .or_else(|_| Url::parse(&format!("https://{s}")))
        .ok()
        .filter(|u| u.has_host())
}
fn matches_url(t: &Url, row: &V) -> Option<&'static str> {
    let s = text(&row["uri"]).trim();
    if s.is_empty() {
        return None;
    }
    match row["match"].as_u64().unwrap_or(0) {
        4 => regex::Regex::new(s)
            .ok()?
            .is_match(t.as_str())
            .then_some("regex"),
        3 => (t.as_str() == s).then_some("exact"),
        2 => t.as_str().starts_with(s).then_some("startsWith"),
        m @ (0 | 1) => {
            let u = parse(s)?;
            let a = t.host_str()?;
            let b = u.host_str()?;
            if a == b && (m == 0 || u.port() == t.port()) {
                Some("host")
            } else if m == 0 && base_domain(a.into()) == base_domain(b.into()) {
                Some("domain")
            } else {
                None
            }
        }
        _ => None,
    }
}
fn web_origin(row: &V) -> Option<String> {
    if row["match"] == 4 {
        return None;
    }
    let url = Url::parse(row["uri"].as_str()?).ok()?;
    matches!(url.scheme(), "http" | "https").then(|| url.origin().ascii_serialization())
}
fn metadata(i: &V, orgs: &[V], cols: &[V]) -> V {
    let l = &i["login"];
    let ids = arr(&i["collectionIds"]);
    let kind = match i["type"].as_i64() {
        Some(1) => "login".into(),
        Some(2) => "note".into(),
        _ => format!("type:{}", i["type"]),
    };
    let passkeys = arr(&l["fido2Credentials"])
        .iter()
        .map(|c| json!({"rpId": c["rpId"], "userName": c["userName"]}))
        .collect::<Vec<_>>();
    let fields = arr(&i["fields"])
        .iter()
        .map(|f| {
            let kind = if f["type"] == 1 { "hidden" } else { "text" };
            json!({"name": f["name"], "type":kind})
        })
        .collect::<Vec<_>>();
    let mut m = json!({
        "id": i["id"], "type": kind, "name": i["name"], "organizationId": i["organizationId"],
        "folderId": i["folderId"], "username": l["username"],
        "uris": arr(&l["uris"]).iter().filter_map(web_origin).collect::<Vec<_>>(),
        "hasPassword": present(&l["password"]), "hasTotp": present(&l["totp"]),
        "hasNotes": present(&i["notes"]), "passkeys": passkeys, "fieldNames": fields,
    });
    if let Some(n) = name(orgs, &i["organizationId"]) {
        m["organizationName"] = n.clone()
    }
    if !ids.is_empty() {
        m["collectionIds"] = json!(ids);
        m["collectionNames"] = json!(
            ids.iter()
                .map(|id| name(cols, id).unwrap_or(id))
                .collect::<Vec<_>>()
        )
    }
    m
}
pub fn list(v: &Vault, f: Filter) -> Result<V> {
    let url = f
        .url
        .as_ref()
        .map(|x| parse(x).context("Invalid URL"))
        .transpose()?;
    let query = f.search.map(|q| q.to_lowercase());
    let mut retry = !f.sync && !f.no_sync && (url.is_some() || query.is_some());
    if f.sync {
        v.sync()?
    }
    loop {
        let orgs = v.rows("organizations")?;
        let cols = v.rows("collections")?;
        let org = scope(&orgs, f.org.as_deref())?;
        let ids = f
            .collection
            .iter()
            .map(|s| resolve(&cols, s, &org))
            .collect::<Result<Vec<_>>>()?;
        let mut out = vec![];
        for i in v.rows("items")? {
            if (!org.is_null() && i["organizationId"] != org)
                || (!ids.is_empty() && !arr(&i["collectionIds"]).iter().any(|id| ids.contains(id)))
            {
                continue;
            }
            match f.r#type {
                Kind::Login if i["type"] != 1 => continue,
                Kind::Note if i["type"] != 2 => continue,
                _ => (),
            }
            let mut m = metadata(&i, &orgs, &cols);
            if let Some(t) = &url {
                let Some(kind) = arr(&i["login"]["uris"])
                    .iter()
                    .filter_map(|u| matches_url(t, u))
                    .min_by_key(|s| match *s {
                        "exact" => 0,
                        "host" => 1,
                        _ => 2,
                    })
                else {
                    continue;
                };
                m["match"] = json!(kind)
            } else if let Some(q) = &query
                && ![&m["name"], &m["username"], &m["organizationName"]]
                    .into_iter()
                    .chain(arr(&i["login"]["uris"]).iter().map(|u| &u["uri"]))
                    .any(|x| text(x).to_lowercase().contains(q))
            {
                continue;
            }
            out.push(m);
        }
        if !out.is_empty() || !retry {
            return Ok(V::Array(out));
        }
        v.sync()?;
        retry = false;
    }
}

fn persist(v: &Vault, id: Option<&str>, data: &V) -> Result<V> {
    let saved = match id {
        Some(id) => v.request("PUT", &format!("/object/item/{id}"), Some(data))?,
        None => v.request("POST", "/object/item", Some(data))?,
    };
    ensure!(present(&saved["id"]), "Missing saved item ID");
    if v.sync().is_err() {
        eprintln!("bw-agent: saved, but subsequent sync failed")
    }
    Ok(saved)
}
pub fn identity(v: &Vault, p: &Profile, action: Identity) -> Result<V> {
    if let Identity::Get {
        sensitive: Some(field),
        ..
    } = &action
    {
        let item = v.item(
            p.sensitive_item_id
                .as_deref()
                .context("Missing sensitiveItemId")?,
        )?;
        return Ok(json!({(field):field_value(&item, field)?}));
    }
    let id = p
        .profile_item_id
        .as_deref()
        .context("Missing profileItemId")?;
    let mut item = v.item(id)?;
    let mut doc: V = serde_json::from_str(text(&item["notes"])).context("Invalid profile note")?;
    ensure!(doc["schema_version"] == 1, "Unsupported profile schema");
    match action {
        Identity::Get { paths, .. } => {
            ensure!(!paths.is_empty(), "Specify a profile path");
            let mut out = json!({});
            for path in paths {
                let mut current = &doc;
                for part in path.split('.') {
                    current = if current.is_array() {
                        current.get(part.parse::<usize>()?)
                    } else {
                        current.get(part)
                    }
                    .context("Missing profile field")?;
                }
                ensure!(!current.is_null(), "Null profile value");
                out[path] = current.clone();
            }
            Ok(out)
        }
        Identity::Set => {
            let patch = stdin_json()?;
            let mut keys = vec![];
            for (path, value) in patch.as_object().unwrap() {
                let mut cur = &mut doc;
                for k in path.split('.') {
                    ensure!(!k.is_empty(), "Empty path segment");
                    if cur.is_null() {
                        *cur = json!({})
                    }
                    cur = match cur {
                        V::Object(obj) => obj.entry(k).or_insert(V::Null),
                        V::Array(a) => a
                            .get_mut(k.parse::<usize>()?)
                            .context("Invalid array index")?,
                        _ => bail!("Invalid profile path"),
                    };
                }
                *cur = value.clone();
                keys.push(path);
            }
            ensure!(doc["schema_version"] == 1, "Invalid schema version");
            item["notes"] = json!(doc.to_string());
            persist(v, Some(id), &item)?;
            Ok(json!({"ok":true,"id":id,"updatedPaths":keys}))
        }
    }
}
fn validate_patch(patch: &V, creating: bool) -> Result<bool> {
    let keys = patch.as_object().context("Expected an item object")?;
    let mut login = false;
    for (key, value) in keys {
        let valid = match key.as_str() {
            "name" => present(value),
            "folderId" | "notes" => value.is_string() || value.is_null(),
            "favorite" => value.is_boolean(),
            "username" | "password" | "totp" => {
                login = true;
                value.is_string() || value.is_null()
            }
            "uris" => {
                login = true;
                value.is_array()
            }
            "generatePassword" => {
                if let Some(opts) = value.as_object() {
                    ensure!(
                        opts.keys()
                            .all(|k| matches!(k.as_str(), "length" | "special")),
                        "Unknown password generation option"
                    );
                }
                if value == true || value.is_object() {
                    ensure!(
                        !keys.contains_key("password"),
                        "Specify password or generatePassword"
                    );
                    login = true;
                }
                value.is_object() || value.is_boolean()
            }
            "fields" => value.is_array(),
            "type" if creating => value == "login" || value == "note",
            "organization" | "organizationId" if creating => present(value),
            "collections" if creating && value.is_string() => present(value),
            "collections" | "collectionIds" if creating => {
                value.as_array().is_some_and(|a| a.iter().all(present))
            }
            _ => bail!("Unknown or unsupported item property"),
        };
        ensure!(valid, "Invalid value for {key}");
    }
    ensure!(
        !(keys.contains_key("organization") && keys.contains_key("organizationId")),
        "Specify only one organization selector"
    );
    ensure!(
        !(keys.contains_key("collections") && keys.contains_key("collectionIds")),
        "Specify only one collection selector"
    );
    ensure!(
        !login || patch["type"] != "note",
        "Login properties cannot be saved on notes"
    );
    Ok(login)
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct FieldPatch {
    name: String,
    value: String,
    #[serde(default, rename = "type", deserialize_with = "field_type")]
    kind: Option<u8>,
    // The SDK emits a null linkedId for text and hidden fields.
    #[serde(default, rename = "linkedId")]
    _linked_id: (),
}
fn field_type<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Option<u8>, D::Error> {
    let v = <V as serde::Deserialize>::deserialize(d)?;
    if v == 0 || v == "text" {
        Ok(Some(0))
    } else if v == 1 || v == "hidden" {
        Ok(Some(1))
    } else {
        Err(serde::de::Error::custom("Invalid field type"))
    }
}
fn merge_fields(item: &mut V, fields: &V) -> Result<bool> {
    let mut dest = match &item["fields"] {
        V::Null => vec![],
        V::Array(fields) => fields.clone(),
        _ => bail!("Invalid stored fields"),
    };
    let mut names = std::collections::HashSet::new();
    for raw in fields.as_array().context("Expected field list")? {
        ensure!(raw.is_object(), "Expected field object");
        let f: FieldPatch =
            serde_json::from_value(raw.clone()).context("Invalid field name, value or type")?;
        ensure!(
            !f.name.is_empty() && names.insert(f.name.clone()),
            "Missing or duplicate field name"
        );
        let mut matches = dest.iter_mut().filter(|e| e["name"] == f.name);
        if let Some(entry) = matches.next() {
            ensure!(matches.next().is_none(), "Ambiguous stored field name");
            ensure!(
                entry["type"] == 0 || entry["type"] == 1,
                "Unsupported stored field type"
            );
            entry["value"] = json!(f.value);
            if let Some(kind) = f.kind {
                entry["type"] = json!(kind);
            }
        } else {
            dest.push(
                json!({"name":f.name,"value":f.value,"type":f.kind.unwrap_or(0),"linkedId":null}),
            );
        }
    }
    if arr(&item["fields"]) == dest {
        return Ok(false);
    }
    item["fields"] = V::Array(dest);
    Ok(true)
}
pub fn save(v: &Vault, id: Option<String>, patch: V) -> Result<V> {
    let login_fields = validate_patch(&patch, id.is_none())?;
    let generated = patch["generatePassword"] == true || patch["generatePassword"].is_object();
    let mut item = if let Some(key) = &id {
        v.item(key)?
    } else {
        ensure!(present(&patch["name"]), "Missing item name");
        let org = if let Some(key) = patch
            .get("organizationId")
            .or_else(|| patch.get("organization"))
        {
            lookup(
                &v.rows("organizations")?,
                text(key),
                &V::Null,
                patch.get("organizationId").is_some(),
            )?
        } else {
            V::Null
        };
        let cols = if let Some(refs) = patch
            .get("collectionIds")
            .or_else(|| patch.get("collections"))
        {
            let keys = refs
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or(std::slice::from_ref(refs));
            ensure!(!keys.is_empty(), "Empty collection selection");
            ensure!(
                !org.is_null(),
                "Collections require an explicit organization"
            );
            let rows = v.rows("collections")?;
            let id_only = patch.get("collectionIds").is_some();
            V::Array(
                keys.iter()
                    .map(|s| lookup(&rows, text(s), &org, id_only))
                    .collect::<Result<_>>()?,
            )
        } else {
            V::Null
        };
        let login = patch["type"] == "login" || login_fields;
        let mut data = json!({"organizationId":org,"collectionIds":cols,"folderId":null,"notes":null,"favorite":false,"fields":[],"reprompt":0});
        if login {
            data["type"] = json!(1);
            data["login"] = json!({"username":null,"password":null,"totp":null,"uris":[]})
        } else {
            data["type"] = json!(2);
            data["secureNote"] = json!({"type":0})
        }
        data
    };
    let mut updated = vec![];
    for key in ["name", "folderId", "notes", "favorite"] {
        if let Some(x) = patch.get(key)
            && item[key] != *x
        {
            item[key] = x.clone();
            updated.push(key)
        }
    }
    if item["type"] == 1 && login_fields {
        let l = &mut item["login"];
        for key in ["username", "password", "totp"] {
            if let Some(x) = patch.get(key)
                && l[key] != *x
            {
                l[key] = x.clone();
                updated.push(key)
            }
        }
        if let Some(uris) = patch.get("uris") {
            let next = V::Array(
                uris.as_array()
                    .context("Expected URI list")?
                    .iter()
                    .map(|u| {
                        if let Some(obj) = u.as_object() {
                            ensure!(
                                obj.keys().all(|k| matches!(k.as_str(), "uri" | "match")),
                                "Unknown URI property"
                            );
                            ensure!(
                                u["match"].is_null() || matches!(u["match"].as_u64(), Some(0..=5)),
                                "Invalid URI match type"
                            );
                        }
                        let s = u
                            .as_str()
                            .or_else(|| u["uri"].as_str())
                            .filter(|s| !s.is_empty())
                            .context("Invalid URI")?;
                        Ok(json!({"match":u["match"],"uri":s}))
                    })
                    .collect::<Result<_>>()?,
            );
            if l["uris"] != next {
                l["uris"] = next;
                updated.push("uris")
            }
        }
        if generated {
            let opts = &patch["generatePassword"];
            let length = opts
                .get("length")
                .map(|x| x.as_f64().context("Invalid password length"))
                .transpose()?
                .unwrap_or(24.);
            let special = opts
                .get("special")
                .map(|x| x.as_bool().context("Invalid special option"))
                .transpose()?
                .unwrap_or(true);
            l["password"] = json!(generate_password(length, special)?);
            updated.push("password(generated)");
        }
    } else {
        ensure!(!login_fields, "Login properties require a login item")
    }
    if let Some(fields) = patch.get("fields")
        && merge_fields(&mut item, fields)?
    {
        updated.push("fields")
    }
    ensure!(!updated.is_empty(), "No item changes to save");
    let saved = persist(v, id.as_deref(), &item)?;
    let mut out = json!({"ok":true,"id":saved["id"],"name":saved["name"]});
    if id.is_some() {
        out["updatedFields"] = json!(updated)
    } else {
        out["type"] = json!(if saved["type"] == 1 { "login" } else { "note" });
        out["generatedPassword"] = json!(generated);
        out["organizationId"] = saved["organizationId"].clone();
        out["collectionIds"] = json!(arr(&saved["collectionIds"]));
    }
    Ok(out)
}

//! The settings an admin changes in the portal while the server runs: mail, invitations, a few
//! switches. Kept as JSON in the database; `.env` only gives the values a new server starts with.

use serde::{Deserialize, Serialize};
use uwulock_mail::{Language, SmtpSettings};
use uwulock_store::Store;
use uwulock_store::secret::{ServerSecret, is_sealed};

const KEY: &str = "settings";

/// What "remember this device" may last, in days; 0 is without end.
pub const REMEMBER_DAYS: [u32; 4] = [30, 90, 365, 0];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    /// The mail server; none means the server sends no mail.
    pub smtp: Option<SmtpSettings>,
    /// For invitations, and for accounts until their owner picks a language.
    pub default_language: Language,
    /// How long an invitation link works.
    pub invitation_days: u32,
    /// A mail when a device logs in to an account for the first time.
    pub new_device_mail: bool,
    /// Whether a master password hint may be kept, and sent by mail when asked for.
    pub password_hints: bool,
    /// Whether "remember this device" may skip two-step login.
    pub remember_two_factor: bool,
    /// For how many days from its last login a remembered device skips two-step login: one of
    /// [`REMEMBER_DAYS`], 0 for no end. Each login with it starts the days again; a shorter
    /// setting holds for devices remembered before as well.
    pub remember_two_factor_days: u32,
    /// The largest attachment or Send file, in MiB.
    pub max_file_mb: u32,
    /// Whether the web vault's password check may ask Have I Been Pwned, through this server,
    /// whether a password was in a breach.
    pub hibp: bool,
    /// Where the addresses of failed logins are (country, city, network), from DB-IP's free
    /// databases downloaded once a month and looked up on this server (docs/failed-logins.md).
    pub geoip: bool,
    /// The other breach sources of the password check (docs/uwu-api.md §15.1): XposedOrNot's
    /// passwords, the public lists of breached sites, the check of addresses, and whether a site
    /// has a page to change the password.
    pub breaches: BreachSettings,
    /// Whether every account may invite people, not only admins.
    pub users_may_invite: bool,
    /// How many accounts one user may bring in, counting invitations that still work.
    pub invitations_per_user: u32,
    /// Security notices: which kinds are not mailed (they are listed all the same).
    pub security_notices: SecurityNoticeSettings,
    /// Rules for every account: two-step login, the key derivation, the master password.
    pub policies: crate::policies::Policies,
    /// Networks the admin portal answers from, like `192.0.2.0/24`; none means everywhere.
    pub admin_networks: Vec<String>,
    /// `/metrics` for Prometheus.
    pub metrics: crate::metrics::MetricsSettings,
    /// The log to Grafana Loki.
    pub loki: crate::loki::LokiSettings,
    /// File requests: links people without an account upload files to. Whether they are there
    /// at all is a feature switch (docs/features.md).
    pub file_requests: FileRequestSettings,
    /// How much an account may keep in files (attachments, Send files, file requests), versions
    /// and own icons, in MiB; none for no limit.
    pub storage_per_user_mb: Option<u64>,
    /// Logging in through an OpenID Connect provider (docs/uwu-api.md §19.1). Changed through its
    /// own endpoints, `/uwu/v1/admin/sso`, never with the rest.
    pub sso: crate::sso::SsoSettings,
    pub honeypot: crate::honeypot::HoneypotSettings,
    /// SCIM from the provider: what a deleted person means, and the token's hash.
    pub scim: crate::scim::ScimSettings,
    /// Earlier states of items: how many, how long.
    pub versions: VersionSettings,
    /// Website icons: fetched by the server, and the icon library.
    pub icons: IconSettings,
    /// Families (Stufe 4d): who may make one, how many members one has at most, how many one
    /// account may own.
    pub families: OrgSettings,
    /// The suite vault of UwUSSH, UwURDP and the other UwU apps (docs/uwu-api.md §6); whether
    /// it is there at all is a feature switch.
    pub suite: SuiteSettings,
    /// Masked addresses: the UwUMail servers this server may talk to for them (§13, §21.8).
    pub masked: MaskedSettings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SuiteSettings {
    /// Records one account may keep in all its spaces together.
    pub max_records: u32,
    /// And how many MiB they may take.
    pub max_mb: u32,
}

impl Default for SuiteSettings {
    fn default() -> Self {
        SuiteSettings { max_records: 50_000, max_mb: 256 }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct MaskedSettings {
    /// The only servers the Lock server sends anything to for masked addresses.
    pub servers: Vec<MaskedServer>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct MaskedServer {
    /// `https://mail.example.com`, without a trailing slash.
    pub url: String,
    /// What the web vault calls it.
    pub name: String,
}

impl MaskedSettings {
    /// The listed server `url` names, whatever slash it ends with.
    pub fn server(&self, url: &str) -> Option<&MaskedServer> {
        let url = url.trim().trim_end_matches('/');
        self.servers.iter().find(|server| server.url.eq_ignore_ascii_case(url))
    }

    /// Checked, and written the way it is kept: addresses without a trailing slash, a name for
    /// each.
    pub fn normalize(&mut self) -> Result<(), String> {
        if self.servers.len() > 20 {
            return Err("At most 20 UwUMail servers can be listed.".into());
        }
        let mut seen = std::collections::HashSet::new();
        for server in &mut self.servers {
            server.url = crate::outbound::checked_url(&server.url, "UwUMail server")?;
            let parsed = reqwest::Url::parse(&server.url).map_err(|error| error.to_string())?;
            // Tokens go there: in the clear only inside this machine or the local network.
            let local = match parsed.host() {
                Some(url::Host::Ipv4(ip)) => !crate::icon_fetch::public(ip.into()),
                Some(url::Host::Ipv6(ip)) => !crate::icon_fetch::public(ip.into()),
                Some(url::Host::Domain(name)) => crate::icon_fetch::normalize_host(name).is_none(),
                None => false,
            };
            if parsed.scheme() != "https" && !local {
                return Err(format!(
                    "UwUMail server: {} has to be reached by https (http only for an address in the local network).",
                    server.url
                ));
            }
            if parsed.path() != "/" || parsed.query().is_some() {
                return Err(format!(
                    "UwUMail server: {} has to be the server's address alone, without a path.",
                    server.url
                ));
            }
            server.name = server.name.trim().to_string();
            if server.name.is_empty() {
                server.name = parsed.host_str().unwrap_or_default().to_string();
            }
            if server.name.chars().count() > 60 || server.name.chars().any(char::is_control) {
                return Err("UwUMail server: a name has at most 60 characters.".into());
            }
            if !seen.insert(server.url.to_ascii_lowercase()) {
                return Err(format!("UwUMail server: {} is listed twice.", server.url));
            }
        }
        Ok(())
    }
}

/// Who may make an organisation of one kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WhoMayCreate {
    Everyone,
    Admins,
    Nobody,
}

/// The rules for one kind of organisation: families today, Stufe 5's organisations with the
/// same keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct OrgSettings {
    pub who_may_create: WhoMayCreate,
    /// Members one has at most, invited ones counting.
    pub max_members: u32,
    /// How many of them one account may own.
    pub per_user: u32,
}

impl Default for OrgSettings {
    fn default() -> Self {
        // Bitwarden's Families plan has six seats.
        OrgSettings { who_may_create: WhoMayCreate::Everyone, max_members: 6, per_user: 1 }
    }
}

impl OrgSettings {
    /// Whether `admin` (or not) may make one.
    pub fn may_create(&self, admin: bool) -> bool {
        match self.who_may_create {
            WhoMayCreate::Everyone => true,
            WhoMayCreate::Admins => admin,
            WhoMayCreate::Nobody => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct VersionSettings {
    /// Versions kept per item; 0 keeps none.
    pub per_item: u32,
    /// Days a version is kept; 0 for no limit.
    pub days: u32,
}

impl Default for VersionSettings {
    fn default() -> Self {
        VersionSettings { per_item: 20, days: 365 }
    }
}

impl VersionSettings {
    /// The rule the store keeps versions by; `on` is the feature switch.
    pub fn rule(&self, on: bool) -> uwulock_store::VersionRule {
        uwulock_store::VersionRule { per_item: self.per_item, days: self.days, paused: !on }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct IconSettings {
    /// The server fetches websites' icons for `/icons/<host>/icon.png`.
    pub automatic: bool,
    /// The icon library, searched in the vault, its icons fetched by the server.
    pub library: bool,
    /// The libraries mirrored: only `selfhst` today.
    pub sources: Vec<String>,
    /// The icon databases that come with the server and are used (`crate::icon_db::ALL`): a
    /// website without an icon gets one of theirs, a device in the home network one by its name,
    /// and Dashboard Icons is part of the library.
    pub databases: Vec<String>,
}

impl Default for IconSettings {
    fn default() -> Self {
        IconSettings {
            automatic: true,
            library: true,
            sources: vec!["selfhst".into()],
            databases: crate::icon_db::ALL.iter().map(|id| id.to_string()).collect(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FileRequestSettings {
    /// Requests one account may have.
    pub per_user: u32,
    /// How far ahead a request may run out.
    pub max_days: u32,
    /// Files one submission may bring.
    pub max_files: u32,
    /// Megabytes one request may hold, all its submissions together; 0 for no cap beyond the
    /// owner's storage (SV-L26).
    pub max_request_mb: u32,
}

impl Default for FileRequestSettings {
    fn default() -> Self {
        FileRequestSettings { per_user: 50, max_days: 90, max_files: 20, max_request_mb: 2048 }
    }
}

impl FileRequestSettings {
    /// [`FileRequestSettings::max_request_mb`] in bytes, `None` for no cap.
    pub fn request_limit(&self) -> Option<i64> {
        (self.max_request_mb > 0).then(|| i64::from(self.max_request_mb) * 1024 * 1024)
    }
}

/// What the password check may ask beyond Have I Been Pwned's passwords (`hibp`), each on its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct BreachSettings {
    /// XposedOrNot's passwords, asked through this server by ten characters of a Keccak-512.
    pub xon_passwords: bool,
    /// The public lists of breached sites (Have I Been Pwned's and XposedOrNot's), fetched by the
    /// server once a day and compared with the vault in the browser.
    pub site_breaches: bool,
    /// Addresses checked at XposedOrNot by the server: the address itself leaves the server, so
    /// each account has to agree to it as well.
    pub email_check: bool,
    /// The server looks whether a website has `/.well-known/change-password`.
    pub change_password: bool,
}

impl Default for BreachSettings {
    fn default() -> Self {
        BreachSettings { xon_passwords: true, site_breaches: true, email_check: false, change_password: true }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SecurityNoticeSettings {
    /// Kinds that are not mailed, like `newDevice`.
    pub mail_off: Vec<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            smtp: None,
            default_language: Language::De,
            invitation_days: 7,
            new_device_mail: true,
            password_hints: true,
            remember_two_factor: true,
            remember_two_factor_days: 90,
            max_file_mb: 500,
            hibp: true,
            geoip: true,
            breaches: BreachSettings::default(),
            users_may_invite: false,
            invitations_per_user: 5,
            security_notices: SecurityNoticeSettings::default(),
            policies: crate::policies::Policies::default(),
            admin_networks: Vec::new(),
            metrics: crate::metrics::MetricsSettings::default(),
            loki: crate::loki::LokiSettings::default(),
            file_requests: FileRequestSettings::default(),
            suite: SuiteSettings::default(),
            storage_per_user_mb: None,
            sso: crate::sso::SsoSettings::default(),
            honeypot: crate::honeypot::HoneypotSettings::default(),
            scim: crate::scim::ScimSettings::default(),
            versions: VersionSettings::default(),
            icons: IconSettings::default(),
            families: OrgSettings::default(),
            masked: MaskedSettings::default(),
        }
    }
}

impl Settings {
    /// The most an account may keep in files, in bytes; none for no limit.
    pub fn storage_limit(&self) -> Option<i64> {
        self.storage_per_user_mb.map(|mb| (mb.min(i64::MAX as u64 / (1024 * 1024)) * 1024 * 1024) as i64)
    }
}

impl Settings {
    /// What the database holds, or `start` for a server that never saved any. The passwords
    /// and keys come opened.
    pub async fn load(store: &Store, start: &Settings, secret: &ServerSecret) -> Result<Settings, String> {
        match store.setting(KEY).await.map_err(|error| error.to_string())? {
            Some(json) => {
                let mut settings: Settings =
                    serde_json::from_str(&json).map_err(|error| format!("the settings in the database: {error}"))?;
                settings.secrets(|field, purpose| secret.open_field(field, purpose))?;
                Ok(settings)
            }
            None => Ok(start.clone()),
        }
    }

    /// Saved with the passwords and keys sealed with the server secret (SV-L18).
    pub async fn save(&self, store: &Store, secret: &ServerSecret) -> Result<(), String> {
        let mut sealed = self.clone();
        sealed.secrets(|field, purpose| secret.seal_field(field, purpose))?;
        store
            .set_setting(KEY, &serde_json::to_string(&sealed).expect("settings serialize"))
            .await
            .map_err(|error| error.to_string())
    }

    /// Seals what an older server kept in plain. Once, at the start.
    pub async fn seal_stored(store: &Store, secret: &ServerSecret) -> Result<(), String> {
        let Some(json) = store.setting(KEY).await.map_err(|error| error.to_string())? else { return Ok(()) };
        let Ok(mut stored) = serde_json::from_str::<Settings>(&json) else { return Ok(()) };
        let mut plain = false;
        stored.secrets(|field, _| {
            plain |= field.as_deref().is_some_and(|value| !value.is_empty() && !is_sealed(value));
            Ok(())
        })?;
        if plain {
            let settings = Settings::load(store, &Settings::default(), secret).await?;
            settings.save(store, secret).await?;
            tracing::info!("the passwords in the settings are sealed now");
        }
        Ok(())
    }

    /// Each password or key in the settings, with what it is for. The SSO client secret is
    /// sealed where it is set (`sso.rs`).
    fn secrets(&mut self, mut each: impl FnMut(&mut Option<String>, &str) -> Result<(), String>) -> Result<(), String> {
        if let Some(smtp) = self.smtp.as_mut() {
            each(&mut smtp.password, "settings.smtp.password")?;
        }
        each(&mut self.loki.password, "settings.loki.password")?;
        Ok(())
    }

    /// The settings as the portal (and `uwulock-server settings get`) shows them: passwords,
    /// keys and tokens never, only whether there is one.
    pub fn for_portal(&self) -> serde_json::Value {
        use serde_json::Value;
        let mut value = serde_json::to_value(self).expect("settings serialize");
        let mut hide = |section: &str, secret: &str, flag: &str| {
            if let Some(object) = value.get_mut(section).and_then(Value::as_object_mut) {
                let set =
                    object.remove(secret).is_some_and(|value| value.as_str().is_some_and(|text| !text.is_empty()));
                object.insert(flag.into(), set.into());
            }
        };
        hide("smtp", "password", "passwordSet");
        hide("metrics", "tokenHash", "tokenSet");
        hide("loki", "password", "passwordSet");
        hide("sso", "clientSecret", "clientSecretSet");
        hide("scim", "tokenHash", "tokenSet");
        value["mailEnabled"] = self.smtp.as_ref().is_some_and(|smtp| smtp.is_set()).into();
        value
    }

    /// These settings with `value` at `path` (`adminNetworks`, `policies.requireTwoFactor.enabled`,
    /// camelCase like the admin portal's), checked: what `uwulock-server settings set` does.
    pub fn with(&self, path: &str, value: serde_json::Value) -> Result<Settings, String> {
        use serde_json::Value;
        let mut whole = serde_json::to_value(self).expect("settings serialize");
        let keys: Vec<&str> = path.split('.').filter(|key| !key.is_empty()).collect();
        let (last, parents) = keys.split_last().ok_or("Which setting? Like adminNetworks or metrics.enabled.")?;
        let mut place = &mut whole;
        for key in parents {
            let object = place.as_object_mut().ok_or_else(|| format!("{path}: {key} holds no settings of its own"))?;
            let next = object.entry(key.to_string()).or_insert_with(|| Value::Object(serde_json::Map::new()));
            if next.is_null() {
                *next = Value::Object(serde_json::Map::new());
            }
            place = next;
        }
        let object = place.as_object_mut().ok_or_else(|| format!("{path} is not a setting"))?;
        // The metrics token is only ever stored as its hash.
        let known = object.contains_key(*last) || (path == "metrics.token");
        if !known {
            return Err(format!("There is no setting {path}."));
        }
        object.insert(last.to_string(), value);
        let mut new: Settings = serde_json::from_value(whole).map_err(|error| format!("{path}: {error}"))?;
        new.metrics.take_token(&self.metrics)?;
        new.check()?;
        Ok(new)
    }

    /// Like [`Settings::with`], from the command line's text: JSON, or else the text as it is,
    /// so a password like `123456` stays text where the setting wants text.
    pub fn with_text(&self, path: &str, text: &str) -> Result<Settings, String> {
        match serde_json::from_str::<serde_json::Value>(text) {
            Ok(parsed) if !parsed.is_string() => self
                .with(path, parsed)
                .or_else(|error| self.with(path, serde_json::Value::String(text.into())).map_err(|_| error)),
            Ok(parsed) => self.with(path, parsed),
            Err(_) => self.with(path, serde_json::Value::String(text.into())),
        }
    }

    /// Checked before saving: what would not work, said so a person can fix it.
    pub fn check(&self) -> Result<(), String> {
        if !(1..=90).contains(&self.invitation_days) {
            return Err("Invitations can last from 1 to 90 days.".into());
        }
        if !REMEMBER_DAYS.contains(&self.remember_two_factor_days) {
            return Err("A device can be remembered for 30, 90 or 365 days, or 0 for no end.".into());
        }
        if !(1..=100).contains(&self.invitations_per_user) {
            return Err("A user may bring in from 1 to 100 people.".into());
        }
        if !(1..=4096).contains(&self.max_file_mb) {
            return Err("Files can be from 1 MB to 4096 MB.".into());
        }
        if let Some(smtp) = &self.smtp
            && (smtp.host.trim().is_empty() || smtp.port == 0 || smtp.from.trim().is_empty())
        {
            return Err("The mail server needs a host, a port and a sender address.".into());
        }
        if let Some(kind) =
            self.security_notices.mail_off.iter().find(|kind| !crate::notices::KINDS.contains(&kind.as_str()))
        {
            return Err(format!("{kind} is no kind of security notice."));
        }
        self.policies.check()?;
        crate::networks::IpNetwork::parse_list(&self.admin_networks)
            .map_err(|error| format!("Admin networks: {error}"))?;
        self.metrics.check()?;
        self.loki.check()?;
        let requests = &self.file_requests;
        if !(1..=1000).contains(&requests.per_user) {
            return Err("An account may have from 1 to 1000 file requests.".into());
        }
        if !(1..=365).contains(&requests.max_days) {
            return Err("A file request may run from 1 to 365 days.".into());
        }
        if !(1..=100).contains(&requests.max_files) {
            return Err("A file request may take from 1 to 100 files at once.".into());
        }
        if self.versions.per_item > 100 {
            return Err("An item keeps at most 100 versions.".into());
        }
        if self.versions.days > 3650 {
            return Err("Versions are kept at most 3650 days (0 for no limit).".into());
        }
        if let Some(source) =
            self.icons.sources.iter().find(|source| !crate::icons::LIBRARY_SOURCES.contains(&source.as_str()))
        {
            return Err(format!("{source} is no icon library this server knows."));
        }
        if let Some(database) =
            self.icons.databases.iter().find(|database| !crate::icon_db::ALL.contains(&database.as_str()))
        {
            return Err(format!("{database} is no icon database this server knows."));
        }
        if self.storage_per_user_mb == Some(0) {
            return Err("The storage per account is at least 1 MB, or no limit.".into());
        }
        if !(2..=50).contains(&self.families.max_members) {
            return Err("A family has from 2 to 50 members at most.".into());
        }
        if self.families.per_user > 10 {
            return Err("One account may own at most 10 families (0 for none).".into());
        }
        if !(1..=1_000_000).contains(&self.suite.max_records) {
            return Err("An account may keep from 1 to 1000000 suite records.".into());
        }
        if !(1..=65_536).contains(&self.suite.max_mb) {
            return Err("The suite vault of an account may take from 1 to 65536 MB.".into());
        }
        self.sso.check()?;
        self.masked.clone().normalize()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn start_values_until_something_is_saved() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open_sqlite(&dir.path().join("db"), &uwulock_store::Options { readers: 1 }).unwrap();
        let secret = ServerSecret::new(dir.path());
        let start = Settings { invitation_days: 3, ..Settings::default() };
        assert_eq!(Settings::load(&store, &start, &secret).await.unwrap(), start);
        let saved = Settings { invitation_days: 14, default_language: Language::En, ..Settings::default() };
        saved.save(&store, &secret).await.unwrap();
        assert_eq!(Settings::load(&store, &start, &secret).await.unwrap(), saved, "the database wins");
    }

    #[tokio::test]
    async fn passwords_are_sealed_in_the_database() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open_sqlite(&dir.path().join("db"), &uwulock_store::Options { readers: 1 }).unwrap();
        let secret = ServerSecret::new(dir.path());
        let smtp = SmtpSettings {
            host: "mail.example.com".into(),
            port: 587,
            from: "vault@example.com".into(),
            password: Some("smtp-geheim".into()),
            ..SmtpSettings::default()
        };
        let mut settings = Settings { smtp: Some(smtp), ..Settings::default() };
        settings.loki.password = Some("loki-geheim".into());
        // What an older server wrote: in plain. Sealed at the start.
        store.set_setting(KEY, &serde_json::to_string(&settings).unwrap()).await.unwrap();
        Settings::seal_stored(&store, &secret).await.unwrap();
        let raw = store.setting(KEY).await.unwrap().unwrap();
        assert!(!raw.contains("geheim") && raw.contains("\"v1."), "{raw}");
        assert_eq!(Settings::load(&store, &Settings::default(), &secret).await.unwrap(), settings);
        settings.save(&store, &secret).await.unwrap();
        assert!(!store.setting(KEY).await.unwrap().unwrap().contains("geheim"));
        assert_eq!(Settings::load(&store, &Settings::default(), &secret).await.unwrap(), settings);
    }

    #[test]
    fn what_would_not_work_is_refused() {
        assert!(Settings::default().check().is_ok());
        assert!(Settings { invitation_days: 0, ..Settings::default() }.check().is_err());
        assert!(Settings { remember_two_factor_days: 31, ..Settings::default() }.check().is_err());
        assert!(Settings { remember_two_factor_days: 0, ..Settings::default() }.check().is_ok(), "no end");
        let smtp = SmtpSettings { host: "mail.example.com".into(), port: 0, ..SmtpSettings::default() };
        assert!(Settings { smtp: Some(smtp), ..Settings::default() }.check().is_err());
    }

    #[test]
    fn one_setting_at_a_time_from_the_command_line() {
        let start = Settings { admin_networks: vec!["192.0.2.0/24".into()], ..Settings::default() };
        let open = start.with("adminNetworks", serde_json::json!([])).unwrap();
        assert!(open.admin_networks.is_empty());
        let on = start.with("policies.requireTwoFactor.enabled", serde_json::json!(true)).unwrap();
        assert!(on.policies.require_two_factor.enabled);
        assert!(start.with("adminNetworks", serde_json::json!(["nonsense"])).is_err(), "checked");
        assert!(start.with("noSuchThing", serde_json::json!(1)).is_err());
        assert_eq!(start.with("rememberTwoFactorDays", serde_json::json!(365)).unwrap().remember_two_factor_days, 365);
        assert!(start.with("rememberTwoFactorDays", serde_json::json!(7)).is_err());
        let token = start.with("metrics.token", serde_json::json!("a-long-token-for-prometheus")).unwrap();
        assert!(token.metrics.token_hash.is_some() && token.metrics.token.is_none(), "only the hash");
        let digits = start.with_text("metrics.token", "12345678901234567890123456").unwrap();
        assert!(digits.metrics.token_hash.is_some(), "digits are text where text is wanted");
        assert_eq!(start.with_text("rememberTwoFactorDays", "365").unwrap().remember_two_factor_days, 365);
        assert!(
            !start.with_text("rememberTwoFactorDays", "7").unwrap_err().contains("invalid type"),
            "the real reason"
        );
    }

    #[test]
    fn older_settings_get_the_defaults_for_what_is_new() {
        let settings: Settings = serde_json::from_str(r#"{"invitationDays": 5}"#).unwrap();
        assert_eq!(settings.invitation_days, 5);
        assert!(settings.remember_two_factor);
        assert_eq!(settings.remember_two_factor_days, 90, "remembered devices: 90 days");
    }
}

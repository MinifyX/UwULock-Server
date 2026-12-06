//! What the mails say, in German and English.
//!
//! Short, and the same shape every time: a line that says what this is, the one thing to do
//! with it (a code, a link), and a line on what to do if it was not you. Plain text first; the
//! HTML is the same text with a little layout, and everything that comes from outside the server
//! — a hint, a device name — is escaped before it goes in.

use crate::Language;

/// Every mail the server writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mail {
    /// From the admin portal: the mail server works.
    Test,
    /// Somebody may make an account, with the link.
    Invitation {
        link: String,
        /// The server's address, as people know it: `vault.example.com`.
        server: String,
        /// Who invited, if a person did.
        invited_by: Option<String>,
        /// The day the link stops working, already written for the reader.
        expires: String,
    },
    /// A code for logging in, when two-step login goes by mail.
    TwoFactorCode { code: String },
    /// A code that proves the address works, before two-step login by mail is turned on.
    TwoFactorSetup { code: String },
    /// A code for moving the account to this address.
    EmailChange { code: String },
    /// The master password hint, if there is one.
    PasswordHint { hint: Option<String> },
    /// A device logged in for the first time.
    NewDevice { device: String, ip: String, time: String },
    /// Two-step login was turned off with the recovery code.
    RecoveryUsed,
    /// The account moved over from Vaultwarden, and its two-step login (`method`: Duo, YubiKey
    /// OTP, U2F) did not: this server does not have it.
    TwoFactorNotMoved { method: String },
    /// Somebody names the reader as an emergency contact, with the link that accepts.
    EmergencyInvited { grantor: String, link: String },
    /// To the grantor: the contact accepted, and waits to be confirmed.
    EmergencyAccepted { grantee: String },
    /// To the contact: the grantor confirmed, access can be asked for from now on.
    EmergencyConfirmed { grantor: String },
    /// To the grantor: the contact asks for access, which comes by itself after the wait.
    EmergencyAsked { grantee: String, takeover: bool, days: i64, reminder: bool },
    /// To the contact: the grantor said yes.
    EmergencyApproved { grantor: String },
    /// To the contact: the grantor said no.
    EmergencyRejected { grantor: String },
    /// To the grantor: nobody said no within the wait, so the contact has access now.
    EmergencyWaited { grantee: String },
    /// To the grantor: the contact set a new master password for the account.
    EmergencyTakenOver { grantee: String },
    /// What happened on the account lately, bundled: failed logins, changed credentials, new
    /// devices. `link` opens the list in the web vault.
    SecurityNotices { notices: Vec<NoticeLine>, link: String },
    /// Somebody uploaded something to one of the reader's file requests; `link` opens it.
    FileRequestArrived { link: String },
    /// Items in the reader's vault are due for a new password; `count` how many, `link` shows
    /// them. The mail names none of them.
    ReminderDue { count: usize, link: String },
    /// To the admins: something on the server needs looking at (`resolved`: is fine again).
    AdminAlert { event: String, detail: String, resolved: bool, server: String },
    /// The code that opens a Send only given addresses may open.
    SendCode { code: String },
    /// Somebody invites the reader into a family (`family`) or an organisation; `link` accepts.
    OrgInvited { organization: String, inviter: String, link: String, family: bool, joining: Joining, server: String },
    /// To the owners: `member` accepted and waits to be confirmed.
    OrgAccepted { member: String, organization: String, family: bool },
    /// To the member: they are confirmed and see what is shared with them.
    OrgConfirmed { organization: String, family: bool },
}

/// How the reader of an organisation's invitation gets in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Joining {
    /// With the account they have.
    Account,
    /// The link makes their account too.
    Register,
    /// They need an account first, and an admin has to invite them to the server for it.
    AskForAccount,
}

/// How the server's mail looks: its name, and the colour of the heading and the button. The
/// default is UwULock's own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Brand {
    pub name: String,
    /// `#rrggbb`: readable with white text on it.
    pub color: String,
    /// Whether the admin changed the name: then the mails say it instead of "UwULock".
    pub custom_name: bool,
}

impl Default for Brand {
    fn default() -> Self {
        Brand { name: "UwULock".into(), color: "#8b5cf6".into(), custom_name: false }
    }
}

/// Only `#rrggbb` goes into the HTML's styles.
fn plain_color(color: &str) -> &str {
    let ok = color.len() == 7 && color.starts_with('#') && color[1..].chars().all(|c| c.is_ascii_hexdigit());
    if ok { color } else { "#8b5cf6" }
}

/// One notice in a [`Mail::SecurityNotices`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NoticeLine {
    /// The notice's kind, as the API names it: `failedLogins`, `newDevice`, …
    pub kind: String,
    /// When, already written for the reader.
    pub time: String,
    pub ip: Option<String>,
    /// The device, already written for the reader: `firefox (Firefox Extension)`.
    pub device: Option<String>,
    /// For failed attempts: how many.
    pub count: Option<i64>,
    /// Somebody the notice names: the emergency contact, the export's format.
    pub about: Option<String>,
}

/// A suite app's `client_id` as people know it.
fn app_name(client_id: &str, de: bool) -> String {
    match client_id {
        "uwussh" => "UwUSSH".into(),
        "uwurdp" => "UwURDP".into(),
        "uwumail" => "UwUMail".into(),
        "uwusuite" if de => "Eine UwU-App".into(),
        "uwusuite" => "An UwU app".into(),
        other => other.to_string(),
    }
}

impl NoticeLine {
    /// What happened, in a few words.
    fn what(&self, de: bool) -> String {
        let count = self.count.unwrap_or(1);
        let about = self.about.clone().unwrap_or_default();
        match (self.kind.as_str(), de) {
            ("failedLogins", true) => format!("{count} falsche Master-Passwörter"),
            ("failedLogins", false) => format!("{count} wrong master passwords"),
            ("failedTwoFactor", true) => format!("{count} falsche Codes der Zwei-Schritt-Anmeldung"),
            ("failedTwoFactor", false) => format!("{count} wrong two-step login codes"),
            ("newDevice", true) => "Anmeldung auf einem neuen Gerät".into(),
            ("newDevice", false) => "Login on a new device".into(),
            ("loginsLimited", true) => {
                "So viele falsche Master-Passwörter von überall, dass neue Geräte gerade warten müssen (deine bekannten Geräte kommen weiter rein)".into()
            }
            ("loginsLimited", false) => {
                "So many wrong master passwords from everywhere that new devices have to wait for now (your known devices still get in)".into()
            }
            ("passwordChanged", true) => "Master-Passwort geändert".into(),
            ("passwordChanged", false) => "Master password changed".into(),
            ("emailChanged", true) => "E-Mail-Adresse geändert".into(),
            ("emailChanged", false) => "Email address changed".into(),
            ("kdfChanged", true) => "Schlüsselableitung (KDF) geändert".into(),
            ("kdfChanged", false) => "Key derivation (KDF) changed".into(),
            ("keysRotated", true) => "Schlüssel des Kontos erneuert".into(),
            ("keysRotated", false) => "Account keys rotated".into(),
            ("twoFactorEnabled", true) => "Zwei-Schritt-Anmeldung eingeschaltet".into(),
            ("twoFactorEnabled", false) => "Two-step login turned on".into(),
            ("twoFactorDisabled", true) => "Zwei-Schritt-Anmeldung ausgeschaltet".into(),
            ("twoFactorDisabled", false) => "Two-step login turned off".into(),
            ("apiKeyCreated", true) => "API-Key erzeugt".into(),
            ("apiKeyCreated", false) => "API key created".into(),
            ("apiKeyRotated", true) => "API-Key erneuert".into(),
            ("apiKeyRotated", false) => "API key rotated".into(),
            ("emergencyAccessRequested", true) => format!("Notfallzugriff angefragt von {about}"),
            ("emergencyAccessRequested", false) => format!("Emergency access requested by {about}"),
            ("emergencyAccessTakenOver", true) => format!("Konto übernommen per Notfallzugriff von {about}"),
            ("emergencyAccessTakenOver", false) => format!("Account taken over through emergency access by {about}"),
            ("loginWithDeviceRequested", true) => "Anfrage „Mit Gerät anmelden“".into(),
            ("loginWithDeviceRequested", false) => "“Log in with device” request".into(),
            ("organizationJoined", true) => format!("Aufgenommen in „{about}“"),
            ("organizationJoined", false) => format!("Joined “{about}”"),
            ("organizationRemoved", true) => format!("Nicht mehr in „{about}“"),
            ("organizationRemoved", false) => format!("No longer in “{about}”"),
            ("organizationRoleChanged", true) => format!("Deine Rolle in „{about}“ wurde geändert"),
            ("organizationRoleChanged", false) => format!("Your role in “{about}” was changed"),
            ("canaryTriggered", true) => "Ein Kanarienvogel hat angeschlagen".into(),
            ("canaryTriggered", false) => "A canary was triggered".into(),
            ("extrasKeyReset", true) => "UwULock-Extras neu angefangen (Schlüssel zurückgesetzt)".into(),
            ("extrasKeyReset", false) => "UwULock extras started over (key reset)".into(),
            ("extrasKeyCreated", true) => "UwULock-Extras-Schlüssel angelegt".into(),
            ("extrasKeyCreated", false) => "UwULock extras key created".into(),
            ("extrasKeyLost", true) => {
                "UwULock-Extras-Schlüssel verloren: Die Schlüssel des Kontos wurden ohne ihn erneuert".into()
            }
            ("extrasKeyLost", false) => "UwULock extras key lost: the account's keys were replaced without it".into(),
            ("extrasKeyRewrapped", true) => "UwULock-Extras-Schlüssel für den neuen Kontoschlüssel eingepackt".into(),
            ("extrasKeyRewrapped", false) => "UwULock extras key wrapped for the new account key".into(),
            ("suiteLogin", true) => {
                format!("{} hat sich angemeldet (Zugriff auf seine Daten im Suite-Tresor)", app_name(&about, true))
            }
            ("suiteLogin", false) => {
                format!("{} logged in (access to its data in the suite vault)", app_name(&about, false))
            }
            ("ssoLinked", true) => format!("Anmeldung über {about} mit dem Konto verknüpft"),
            ("ssoLinked", false) => format!("Login through {about} linked to the account"),
            ("maskedConnected", true) => format!("Mit UwUMail verbunden ({about}) für maskierte Adressen"),
            ("maskedConnected", false) => format!("Connected to UwUMail ({about}) for masked addresses"),
            ("maskedDisconnected", true) => format!("Verbindung zu UwUMail ({about}) getrennt"),
            ("maskedDisconnected", false) => format!("Disconnected from UwUMail ({about})"),
            ("maskedApiKeyCreated", true) => format!("API-Key für maskierte Adressen erzeugt: {about}"),
            ("maskedApiKeyCreated", false) => format!("API key for masked addresses created: {about}"),
            ("travelModeEnabled", true) => "Reisemodus eingeschaltet".into(),
            ("travelModeEnabled", false) => "Travel mode switched on".into(),
            ("travelModeDisabled", true) => "Reisemodus ausgeschaltet".into(),
            ("travelModeDisabled", false) => "Travel mode switched off".into(),
            ("travelDisableFailed", true) => "Ein Versuch, den Reisemodus auszuschalten, ist gescheitert".into(),
            ("travelDisableFailed", false) => "A try to switch travel mode off failed".into(),
            ("vaultExported", true) => "Tresor exportiert".into(),
            ("vaultExported", false) => "Vault exported".into(),
            ("kdfBelowMinimum", true) => {
                "Deine Schlüsselableitung (KDF) ist schwächer als dieser Server verlangt: Stell sie im Web-Tresor um"
                    .into()
            }
            ("kdfBelowMinimum", false) => {
                "Your key derivation (KDF) is weaker than this server asks for: switch it in the web vault".into()
            }
            (other, _) => other.to_string(),
        }
    }

    fn render(&self, de: bool) -> String {
        let mut line = format!("{}: {}", self.time, self.what(de));
        let mut from = Vec::new();
        if let Some(device) = &self.device {
            from.push(device.clone());
        }
        if let Some(ip) = &self.ip {
            from.push(format!("IP {ip}"));
        }
        if !from.is_empty() {
            line.push_str(&format!(" ({})", from.join(", ")));
        }
        line
    }
}

/// An admin alert's event, in words.
fn event_text(event: &str, de: bool) -> &'static str {
    match (event, de) {
        ("backupFailed", true) => "Das Backup ist fehlgeschlagen",
        ("backupFailed", false) => "The backup failed",
        ("backupStale", true) => "Das letzte gelungene Backup ist zu alt",
        ("backupStale", false) => "The last good backup is too old",
        ("certificateExpiring", true) => "Das Zertifikat läuft bald ab",
        ("certificateExpiring", false) => "The certificate expires soon",
        ("updateAvailable", true) => "Ein Update ist verfügbar",
        ("updateAvailable", false) => "An update is available",
        ("manyFailedLogins", true) => "Viele fehlgeschlagene Anmeldungen",
        ("manyFailedLogins", false) => "Many failed logins",
        ("diskLow", true) => "Die Platte ist fast voll",
        ("diskLow", false) => "The disk is almost full",
        ("mailFailing", true) => "Der Mailversand ist gestört",
        ("mailFailing", false) => "Sending mail is failing",
        ("honeypotHit", true) => "Treffer im Honeypot",
        ("honeypotHit", false) => "Honeypot hit",
        ("test", true) => "Test aus dem Admin-Portal",
        ("test", false) => "Test from the admin portal",
        (_, true) => "Ein Ereignis auf dem Server",
        (_, false) => "Something on the server",
    }
}

/// An admin alert's title and text, for the channels that are not mail (ntfy, Gotify, Matrix).
pub fn alert_text(event: &str, detail: &str, resolved: bool, server: &str, language: Language) -> (String, String) {
    let de = language == Language::De;
    let what = event_text(event, de);
    let title = match (resolved, de) {
        (false, _) => format!("UwULock {server}: {what}"),
        (true, true) => format!("UwULock {server}: wieder in Ordnung – {what}"),
        (true, false) => format!("UwULock {server}: resolved – {what}"),
    };
    (title, detail.to_string())
}

struct Text {
    subject: String,
    /// Paragraphs. The one that is `highlight` is shown large: the code, or the link.
    lines: Vec<String>,
    highlight: Option<String>,
    button: Option<(String, String)>,
    footer: String,
}

impl Mail {
    /// Subject, plain text and HTML, in UwULock's own look.
    pub fn render(&self, language: Language) -> (String, String, String) {
        self.render_branded(language, &Brand::default())
    }

    /// Subject, plain text and HTML, with the server's name and colour.
    pub fn render_branded(&self, language: Language, brand: &Brand) -> (String, String, String) {
        let mut text = self.text(language);
        if brand.custom_name {
            text.subject = text.subject.replace("UwULock", &brand.name);
            text.footer = if language == Language::De {
                format!("Diese Mail kommt von {}.", brand.name)
            } else {
                format!("This mail comes from {}.", brand.name)
            };
        }
        let color = plain_color(&brand.color);
        let mut plain = String::new();
        let mut html = String::new();
        for line in &text.lines {
            plain.push_str(line);
            plain.push_str("\n\n");
            html.push_str(&format!("<p style=\"margin:0 0 16px\">{}</p>", escape(line)));
            if let Some(highlight) = text.highlight.as_ref().filter(|_| line == &text.lines[0]) {
                plain.push_str(highlight);
                plain.push_str("\n\n");
                html.push_str(&format!(
                    "<p style=\"margin:0 0 16px;font-size:28px;font-weight:700;letter-spacing:4px;\
                     font-family:ui-monospace,Menlo,Consolas,monospace\">{}</p>",
                    escape(highlight)
                ));
            }
            if let Some((label, link)) = text.button.as_ref().filter(|_| line == &text.lines[0]) {
                plain.push_str(link);
                plain.push_str("\n\n");
                html.push_str(&format!(
                    "<p style=\"margin:0 0 16px\"><a href=\"{link}\" style=\"display:inline-block;padding:12px 20px;\
                     border-radius:10px;background:{color};color:#ffffff;text-decoration:none;font-weight:600\">{label}</a></p>\
                     <p style=\"margin:0 0 16px;font-size:13px;color:#6b7280;word-break:break-all\">{link}</p>",
                    link = escape(link),
                    label = escape(label)
                ));
            }
        }
        plain.push_str("-- \n");
        plain.push_str(&text.footer);
        plain.push('\n');
        let html = format!(
            "<!doctype html><html><body style=\"margin:0;padding:24px;background:#f5f3ff;\
             font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:#1f2937;line-height:1.5\">\
             <div style=\"max-width:520px;margin:0 auto;background:#ffffff;border-radius:16px;padding:28px\">\
             <p style=\"margin:0 0 20px;font-weight:700;font-size:18px;color:{color}\">{name}</p>{html}\
             <p style=\"margin:24px 0 0;font-size:12px;color:#9ca3af\">{}</p></div></body></html>",
            escape(&text.footer),
            name = escape(&brand.name),
        );
        (text.subject, plain, html)
    }

    fn text(&self, language: Language) -> Text {
        let de = language == Language::De;
        let footer = if de {
            "Diese Mail kommt von deinem UwULock Server.".to_string()
        } else {
            "This mail comes from your UwULock Server.".to_string()
        };
        let not_you = |de: bool| {
            if de {
                "Warst du das nicht? Dann ändere dein Master-Passwort und sag der Verwaltung deines Servers Bescheid."
                    .to_string()
            } else {
                "Wasn't you? Change your master password and tell whoever runs your server.".to_string()
            }
        };
        match self {
            Mail::Test => Text {
                subject: if de { "Testmail von UwULock" } else { "Test mail from UwULock" }.into(),
                lines: vec![if de {
                    "Wenn du das liest, kann dein UwULock Server Mails verschicken. (◕‿◕✿)"
                } else {
                    "If you can read this, your UwULock Server can send mail. (◕‿◕✿)"
                }
                .into()],
                highlight: None,
                button: None,
                footer,
            },
            Mail::Invitation { link, server, invited_by, expires } => {
                let who = invited_by.clone();
                Text {
                    subject: if de { format!("Einladung zu UwULock auf {server}") } else { format!("You're invited to UwULock on {server}") },
                    lines: vec![
                        match (de, who) {
                            (true, Some(who)) => format!("{who} hat dich zu UwULock auf {server} eingeladen. Leg hier dein Konto an:"),
                            (true, None) => format!("Du bist zu UwULock auf {server} eingeladen. Leg hier dein Konto an:"),
                            (false, Some(who)) => format!("{who} invited you to UwULock on {server}. Create your account here:"),
                            (false, None) => format!("You're invited to UwULock on {server}. Create your account here:"),
                        },
                        if de {
                            format!("Der Link gilt bis {expires}. Danach braucht es eine neue Einladung.")
                        } else {
                            format!("The link works until {expires}. After that, you need a new invitation.")
                        },
                        if de {
                            "Dein Master-Passwort verlässt nie dein Gerät: Merk es dir gut, niemand kann es dir zurückholen."
                        } else {
                            "Your master password never leaves your device: remember it well, nobody can get it back for you."
                        }
                        .into(),
                    ],
                    highlight: None,
                    button: Some((if de { "Konto anlegen" } else { "Create account" }.into(), link.clone())),
                    footer,
                }
            }
            Mail::TwoFactorCode { code } => Text {
                subject: if de { format!("Dein Anmeldecode: {code}") } else { format!("Your login code: {code}") },
                lines: vec![
                    if de { "Hier ist dein Code für die Anmeldung bei UwULock:" } else { "Here is your code for logging in to UwULock:" }
                        .into(),
                    if de { "Er gilt 10 Minuten." } else { "It works for 10 minutes." }.into(),
                    not_you(de),
                ],
                highlight: Some(code.clone()),
                button: None,
                footer,
            },
            Mail::TwoFactorSetup { code } => Text {
                subject: if de { "Zwei-Schritt-Anmeldung per Mail einrichten" } else { "Set up two-step login by mail" }.into(),
                lines: vec![
                    if de {
                        "Mit diesem Code schaltest du die Zwei-Schritt-Anmeldung per Mail ein:"
                    } else {
                        "This code turns on two-step login by mail:"
                    }
                    .into(),
                    if de { "Er gilt 10 Minuten." } else { "It works for 10 minutes." }.into(),
                    not_you(de),
                ],
                highlight: Some(code.clone()),
                button: None,
                footer,
            },
            Mail::EmailChange { code } => Text {
                subject: if de { "Neue Adresse für UwULock bestätigen" } else { "Confirm your new address for UwULock" }.into(),
                lines: vec![
                    if de {
                        "Mit diesem Code ziehst du dein UwULock-Konto auf diese Adresse um:"
                    } else {
                        "This code moves your UwULock account to this address:"
                    }
                    .into(),
                    if de { "Er gilt 10 Minuten." } else { "It works for 10 minutes." }.into(),
                    if de {
                        "Hast du das nicht angefordert? Dann kannst du diese Mail einfach löschen."
                    } else {
                        "Didn't ask for this? Then just delete this mail."
                    }
                    .into(),
                ],
                highlight: Some(code.clone()),
                button: None,
                footer,
            },
            Mail::PasswordHint { hint } => Text {
                subject: if de { "Dein Master-Passwort-Hinweis" } else { "Your master password hint" }.into(),
                lines: match hint {
                    Some(hint) => vec![
                        if de { "Du hast dir diesen Hinweis zu deinem Master-Passwort hinterlegt:" } else { "This is the hint you left for your master password:" }
                            .into(),
                        hint.clone(),
                    ],
                    None => vec![if de {
                        "Du hast keinen Hinweis zu deinem Master-Passwort hinterlegt."
                    } else {
                        "You didn't leave a hint for your master password."
                    }
                    .into()],
                },
                highlight: None,
                button: None,
                footer,
            },
            Mail::NewDevice { device, ip, time } => Text {
                subject: if de { "Neue Anmeldung bei UwULock" } else { "New login to UwULock" }.into(),
                lines: vec![
                    if de {
                        format!("Ein neues Gerät hat sich bei deinem Konto angemeldet: {device}, von {ip}, am {time}.")
                    } else {
                        format!("A new device logged in to your account: {device}, from {ip}, on {time}.")
                    },
                    not_you(de),
                ],
                highlight: None,
                button: None,
                footer,
            },
            Mail::RecoveryUsed => Text {
                subject: if de { "Zwei-Schritt-Anmeldung ausgeschaltet" } else { "Two-step login turned off" }.into(),
                lines: vec![
                    if de {
                        "Mit deinem Wiederherstellungscode wurde gerade die Zwei-Schritt-Anmeldung deines Kontos ausgeschaltet."
                    } else {
                        "Your recovery code was just used to turn off two-step login for your account."
                    }
                    .into(),
                    if de {
                        "Richte sie im Web-Tresor wieder ein, damit dein Konto geschützt bleibt."
                    } else {
                        "Set it up again in the web vault, so your account stays protected."
                    }
                    .into(),
                    not_you(de),
                ],
                highlight: None,
                button: None,
                footer,
            },
            Mail::TwoFactorNotMoved { method } => Text {
                subject: if de { "Deine Zwei-Schritt-Anmeldung ist nicht mitgekommen" } else { "Your two-step login did not come along" }.into(),
                lines: vec![
                    if de {
                        format!("Dein Konto ist von Vaultwarden zu UwULock umgezogen. Die Zwei-Schritt-Anmeldung mit {method} gibt es hier nicht; dein Konto braucht jetzt nur noch das Master-Passwort.")
                    } else {
                        format!("Your account moved from Vaultwarden to UwULock. Two-step login with {method} doesn't exist here, so your account now only needs the master password.")
                    },
                    if de {
                        "Richte im Web-Tresor unter Einstellungen → Zwei-Schritt-Anmeldung eine neue ein: eine Authenticator-App, einen Sicherheitsschlüssel oder Codes per Mail."
                    } else {
                        "Set up a new one in the web vault under Settings → Two-step login: an authenticator app, a security key or codes by mail."
                    }
                    .into(),
                ],
                highlight: None,
                button: None,
                footer,
            },
            Mail::FileRequestArrived { link } => Text {
                subject: if de {
                    "Zu einer deiner Datei-Anfragen ist etwas angekommen".into()
                } else {
                    "Something arrived for one of your file requests".into()
                },
                lines: vec![
                    if de {
                        "Jemand hat über eine deiner Datei-Anfragen Dateien oder eine Nachricht hochgeladen. Verschlüsselt, nur du kannst sie öffnen."
                    } else {
                        "Somebody uploaded files or a message to one of your file requests. It is encrypted; only you can open it."
                    }
                    .into(),
                ],
                highlight: None,
                button: Some((if de { "Im Web-Tresor ansehen" } else { "Open in the web vault" }.into(), link.clone())),
                footer,
            },
            Mail::ReminderDue { count, link } => Text {
                subject: match (de, *count) {
                    (true, 1) => "Ein Eintrag in deinem Tresor ist fällig".into(),
                    (true, _) => format!("{count} Einträge in deinem Tresor sind fällig"),
                    (false, 1) => "An item in your vault is due for a new password".into(),
                    (false, _) => format!("{count} items in your vault are due for a new password"),
                },
                lines: vec![
                    if de {
                        "Du wolltest daran erinnert werden, ein Passwort zu erneuern. Welche Einträge es sind, siehst du im Web-Tresor; diese Mail nennt sie nicht."
                    } else {
                        "You asked to be reminded to renew a password. The web vault shows which items it is; this mail names none of them."
                    }
                    .into(),
                ],
                highlight: None,
                button: Some((if de { "Fällige Einträge ansehen" } else { "See the items that are due" }.into(), link.clone())),
                footer,
            },
            Mail::EmergencyInvited { grantor, link } => Text {
                subject: if de { format!("{grantor} möchte dich als Notfallkontakt") } else { format!("{grantor} wants you as an emergency contact") },
                lines: vec![
                    if de {
                        format!("{grantor} möchte, dass du im Notfall auf den UwULock-Tresor zugreifen kannst. Nimm die Einladung hier an:")
                    } else {
                        format!("{grantor} wants you to be able to reach their UwULock vault in an emergency. Accept the invitation here:")
                    },
                    if de {
                        "Zugriff bekommst du erst, wenn du ihn anfragst und die Wartezeit ohne Einspruch vorbei ist."
                    } else {
                        "You only get access when you ask for it and the waiting time passes without a no."
                    }
                    .into(),
                ],
                highlight: None,
                button: Some((if de { "Einladung annehmen" } else { "Accept invitation" }.into(), link.clone())),
                footer,
            },
            Mail::EmergencyAccepted { grantee } => Text {
                subject: if de { format!("{grantee} ist jetzt dein Notfallkontakt") } else { format!("{grantee} is your emergency contact now") },
                lines: vec![
                    if de {
                        format!("{grantee} hat deine Einladung als Notfallkontakt angenommen.")
                    } else {
                        format!("{grantee} accepted your invitation as an emergency contact.")
                    },
                    if de {
                        "Bestätige den Kontakt im Web-Tresor unter Einstellungen → Notfallzugriff. Vergleiche dabei den Fingerabdruck-Satz mit ihm oder ihr."
                    } else {
                        "Confirm the contact in the web vault under Settings → Emergency access, and compare the fingerprint phrase with them."
                    }
                    .into(),
                ],
                highlight: None,
                button: None,
                footer,
            },
            Mail::EmergencyConfirmed { grantor } => Text {
                subject: if de { format!("{grantor} hat dich als Notfallkontakt bestätigt") } else { format!("{grantor} confirmed you as an emergency contact") },
                lines: vec![if de {
                    format!("{grantor} hat dich bestätigt. Im Notfall kannst du im Web-Tresor unter Einstellungen → Notfallzugriff Zugriff anfragen.")
                } else {
                    format!("{grantor} confirmed you. In an emergency, ask for access in the web vault under Settings → Emergency access.")
                }],
                highlight: None,
                button: None,
                footer,
            },
            Mail::EmergencyAsked { grantee, takeover, days, reminder } => Text {
                subject: match (de, reminder) {
                    (true, false) => format!("{grantee} fragt Notfallzugriff an"),
                    (true, true) => format!("Erinnerung: {grantee} fragt Notfallzugriff an"),
                    (false, false) => format!("{grantee} asks for emergency access"),
                    (false, true) => format!("Reminder: {grantee} asks for emergency access"),
                },
                lines: vec![
                    match (de, takeover) {
                        (true, false) => format!("{grantee} möchte deinen Tresor ansehen."),
                        (true, true) => format!("{grantee} möchte dein Konto übernehmen und ein neues Master-Passwort setzen."),
                        (false, false) => format!("{grantee} wants to see your vault."),
                        (false, true) => format!("{grantee} wants to take over your account and set a new master password."),
                    },
                    if de {
                        format!("Wenn du nicht ablehnst, bekommt {grantee} den Zugriff nach {days} Tag(en) von selbst. Ablehnen kannst du im Web-Tresor unter Einstellungen → Notfallzugriff.")
                    } else {
                        format!("Unless you say no, {grantee} gets access by itself after {days} day(s). You can say no in the web vault under Settings → Emergency access.")
                    },
                ],
                highlight: None,
                button: None,
                footer,
            },
            Mail::EmergencyApproved { grantor } => Text {
                subject: if de { format!("{grantor} hat deinen Notfallzugriff freigegeben") } else { format!("{grantor} approved your emergency access") },
                lines: vec![if de {
                    format!("Du kannst jetzt im Web-Tresor unter Einstellungen → Notfallzugriff auf den Tresor von {grantor} zugreifen.")
                } else {
                    format!("You can now reach {grantor}'s vault in the web vault under Settings → Emergency access.")
                }],
                highlight: None,
                button: None,
                footer,
            },
            Mail::EmergencyRejected { grantor } => Text {
                subject: if de { format!("{grantor} hat den Notfallzugriff abgelehnt") } else { format!("{grantor} said no to emergency access") },
                lines: vec![if de {
                    format!("{grantor} hat deine Anfrage auf Notfallzugriff abgelehnt.")
                } else {
                    format!("{grantor} said no to your request for emergency access.")
                }],
                highlight: None,
                button: None,
                footer,
            },
            Mail::EmergencyWaited { grantee } => Text {
                subject: if de { format!("{grantee} hat jetzt Notfallzugriff") } else { format!("{grantee} has emergency access now") },
                lines: vec![
                    if de {
                        format!("Die Wartezeit ist vorbei, ohne dass du abgelehnt hast: {grantee} kann jetzt auf deinen Tresor zugreifen.")
                    } else {
                        format!("The waiting time passed without a no from you: {grantee} can now reach your vault.")
                    },
                    not_you(de),
                ],
                highlight: None,
                button: None,
                footer,
            },
            Mail::EmergencyTakenOver { grantee } => Text {
                subject: if de { "Dein Konto wurde übernommen" } else { "Your account was taken over" }.into(),
                lines: vec![if de {
                    format!("{grantee} hat mit dem Notfallzugriff ein neues Master-Passwort für dein Konto gesetzt. Die Zwei-Schritt-Anmeldung ist ausgeschaltet, alle Geräte sind abgemeldet.")
                } else {
                    format!("{grantee} used emergency access to set a new master password for your account. Two-step login is off, and every device is logged out.")
                }],
                highlight: None,
                button: None,
                footer,
            },
            Mail::SecurityNotices { notices, link } => {
                let mut lines = vec![if de {
                    "Auf deinem UwULock-Konto ist gerade Folgendes passiert. Alle Hinweise stehen im Web-Tresor unter Einstellungen → Sicherheit:"
                } else {
                    "This just happened on your UwULock account. All notices are in the web vault under Settings → Security:"
                }
                .to_string()];
                lines.extend(notices.iter().map(|notice| notice.render(de)));
                lines.push(not_you(de));
                let failed = notices
                    .iter()
                    .any(|notice| notice.kind.starts_with("failed") || notice.kind == "loginsLimited");
                Text {
                    subject: match (failed, de) {
                        (true, true) => "Fehlgeschlagene Anmeldungen bei UwULock".into(),
                        (true, false) => "Failed logins to UwULock".into(),
                        (false, true) => "Sicherheitshinweis zu deinem UwULock-Konto".into(),
                        (false, false) => "Security notice for your UwULock account".into(),
                    },
                    lines,
                    highlight: None,
                    button: Some((if de { "Im Web-Tresor ansehen" } else { "Open in the web vault" }.into(), link.clone())),
                    footer,
                }
            }
            Mail::OrgInvited { organization, inviter, link, family, joining, server } => {
                let what = match (de, family) {
                    (true, true) => format!("die Familie „{organization}“"),
                    (true, false) => format!("die Organisation „{organization}“"),
                    (false, true) => format!("the family “{organization}”"),
                    (false, false) => format!("the organisation “{organization}”"),
                };
                let next = match (de, joining) {
                    (true, Joining::Account) => "Melde dich an und nimm die Einladung an:".to_string(),
                    (true, Joining::Register) => "Leg mit diesem Link dein Konto an, dann bist du dabei:".to_string(),
                    (true, Joining::AskForAccount) => format!(
                        "Dafür brauchst du ein Konto auf {server}. Bitte die Verwaltung des Servers um eine Einladung und öffne danach diesen Link:"
                    ),
                    (false, Joining::Account) => "Log in and accept the invitation:".to_string(),
                    (false, Joining::Register) => "Create your account with this link, and you're in:".to_string(),
                    (false, Joining::AskForAccount) => format!(
                        "For that you need an account on {server}. Ask whoever runs the server for an invitation, then open this link:"
                    ),
                };
                Text {
                    subject: if de { format!("{inviter} lädt dich in {what} ein") } else { format!("{inviter} invites you to {what}") },
                    lines: vec![
                        if de {
                            format!("{inviter} lädt dich in {what} auf UwULock ({server}) ein, um Passwörter und mehr zu teilen. {next}")
                        } else {
                            format!("{inviter} invites you to {what} on UwULock ({server}) to share passwords and more. {next}")
                        },
                        if de {
                            "Der Link gilt fünf Tage; danach braucht es eine neue Einladung."
                        } else {
                            "The link works for five days; after that, you need a new invitation."
                        }
                        .into(),
                    ],
                    highlight: None,
                    button: Some((if de { "Einladung annehmen" } else { "Accept invitation" }.into(), link.clone())),
                    footer,
                }
            }
            Mail::OrgAccepted { member, organization, family } => Text {
                subject: match (de, family) {
                    (true, true) => format!("{member} möchte in die Familie „{organization}“"),
                    (true, false) => format!("{member} möchte in die Organisation „{organization}“"),
                    (false, _) => format!("{member} wants to join “{organization}”"),
                },
                lines: vec![
                    if de {
                        format!("{member} hat die Einladung angenommen und wartet darauf, bestätigt zu werden.")
                    } else {
                        format!("{member} accepted the invitation and waits to be confirmed.")
                    },
                    if de {
                        "Bestätige im Web-Tresor unter „Mitglieder“. Vergleiche dabei den Fingerabdruck-Satz mit ihm oder ihr: Nur dann landet der Schlüssel beim Richtigen."
                    } else {
                        "Confirm them in the web vault under “Members”, and compare the fingerprint phrase with them: only then does the key end up with the right person."
                    }
                    .into(),
                ],
                highlight: None,
                button: None,
                footer,
            },
            Mail::OrgConfirmed { organization, family } => Text {
                subject: match (de, family) {
                    (true, true) => format!("Du bist jetzt in der Familie „{organization}“"),
                    (true, false) => format!("Du bist jetzt in der Organisation „{organization}“"),
                    (false, _) => format!("You're in “{organization}” now"),
                },
                lines: vec![if de {
                    "Du bist bestätigt. Was mit dir geteilt wird, siehst du ab jetzt in deinem Tresor, auf jedem Gerät nach dem nächsten Sync."
                } else {
                    "You're confirmed. What is shared with you shows up in your vault from now on, on every device after its next sync."
                }
                .into()],
                highlight: None,
                button: None,
                footer,
            },
            Mail::AdminAlert { event, detail, resolved, server } => {
                let (title, _) = alert_text(event, detail, *resolved, server, language);
                let mut lines = vec![title.clone()];
                if !detail.is_empty() {
                    lines.push(detail.clone());
                }
                lines.push(if de {
                    "Die Diagnose im Admin-Portal sagt mehr. Welche Ereignisse wohin gehen, stellst du unter Benachrichtigungen ein."
                } else {
                    "The diagnosis in the admin portal says more. Which events go where is set under Notifications."
                }
                .into());
                Text { subject: title, lines, highlight: None, button: None, footer }
            }
            Mail::SendCode { code } => Text {
                subject: if de {
                    format!("Dein Code für den Send: {code}")
                } else {
                    format!("Your Send verification code is {code}")
                },
                lines: vec![
                    if de {
                        "Jemand hat dir einen Send geschickt, den nur du öffnen darfst. Gib diesen Code auf der Seite ein:"
                    } else {
                        "Somebody sent you a Send only you may open. Enter this code on its page:"
                    }
                    .into(),
                    if de {
                        "Der Code gilt 5 Minuten und nur einmal. Hast du nichts geöffnet? Dann lösch diese Mail einfach."
                    } else {
                        "The code works for 5 minutes, once. Didn't open anything? Just delete this mail."
                    }
                    .into(),
                ],
                highlight: Some(code.clone()),
                button: None,
                footer,
            },
        }
    }
}

fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_code_is_in_the_text_and_the_html() {
        let (subject, text, html) = Mail::TwoFactorCode { code: "042317".into() }.render(Language::De);
        assert!(subject.contains("042317"));
        assert!(text.contains("042317") && text.contains("10 Minuten"));
        assert!(html.contains("042317"));
    }

    #[test]
    fn an_invitation_carries_its_link() {
        let mail = Mail::Invitation {
            link: "https://vault.example.com/#/finish-signup?token=abc&email=nyu%40example.com".into(),
            server: "vault.example.com".into(),
            invited_by: Some("Mika".into()),
            expires: "2. Oktober 2026".into(),
        };
        let (subject, text, html) = mail.render(Language::De);
        assert!(subject.contains("vault.example.com"));
        assert!(text.contains("Mika hat dich") && text.contains("token=abc"));
        assert!(
            html.contains("href=\"https://vault.example.com/#/finish-signup?token=abc&amp;email=nyu%40example.com\"")
        );
        let (_, english, _) = mail.render(Language::En);
        assert!(english.contains("Mika invited you"));
    }

    #[test]
    fn what_comes_from_outside_is_escaped() {
        let (_, text, html) = Mail::PasswordHint { hint: Some("<b>cat</b> & \"dog\"".into()) }.render(Language::En);
        assert!(text.contains("<b>cat</b>"), "plain text stays as it is");
        assert!(html.contains("&lt;b&gt;cat&lt;/b&gt; &amp; &quot;dog&quot;"));
        assert!(!html.contains("<b>cat"));
    }

    #[test]
    fn every_mail_has_both_languages() {
        let mails = [
            Mail::Test,
            Mail::TwoFactorSetup { code: "1".into() },
            Mail::EmailChange { code: "1".into() },
            Mail::PasswordHint { hint: None },
            Mail::NewDevice { device: "Firefox".into(), ip: "192.0.2.1".into(), time: "now".into() },
            Mail::RecoveryUsed,
            Mail::TwoFactorNotMoved { method: "Duo".into() },
            Mail::EmergencyInvited { grantor: "Nyu".into(), link: "https://vault.example.com/".into() },
            Mail::EmergencyAccepted { grantee: "Mika".into() },
            Mail::FileRequestArrived { link: "https://vault.example.com/#/file-requests/x".into() },
            Mail::ReminderDue { count: 2, link: "https://vault.example.com/#/vault?due=1".into() },
            Mail::EmergencyConfirmed { grantor: "Nyu".into() },
            Mail::EmergencyAsked { grantee: "Mika".into(), takeover: true, days: 7, reminder: true },
            Mail::EmergencyApproved { grantor: "Nyu".into() },
            Mail::EmergencyRejected { grantor: "Nyu".into() },
            Mail::EmergencyWaited { grantee: "Mika".into() },
            Mail::EmergencyTakenOver { grantee: "Mika".into() },
            Mail::SecurityNotices {
                notices: vec![NoticeLine { kind: "failedLogins".into(), count: Some(5), ..NoticeLine::default() }],
                link: "https://vault.example.com/".into(),
            },
            Mail::OrgInvited {
                organization: "Katzen".into(),
                inviter: "Nyu".into(),
                link: "https://vault.example.com/#/accept-organization".into(),
                family: true,
                joining: Joining::Register,
                server: "vault.example.com".into(),
            },
            Mail::OrgAccepted { member: "Mio".into(), organization: "Katzen".into(), family: true },
            Mail::OrgConfirmed { organization: "Katzen".into(), family: true },
            Mail::AdminAlert {
                event: "diskLow".into(),
                detail: "2 GB free".into(),
                resolved: false,
                server: "vault.example.com".into(),
            },
            Mail::SendCode { code: "123456".into() },
        ];
        for mail in mails {
            let (de, _, _) = mail.render(Language::De);
            let (en, _, _) = mail.render(Language::En);
            assert_ne!(de, en, "{mail:?}");
        }
    }

    #[test]
    fn a_brand_names_the_server_and_colours_the_mail() {
        let brand = Brand { name: "Post & Co".into(), color: "#0369a1".into(), custom_name: true };
        let (subject, text, html) = Mail::Test.render_branded(Language::En, &brand);
        assert_eq!(subject, "Test mail from Post & Co");
        assert!(text.ends_with("This mail comes from Post & Co.\n"));
        assert!(html.contains("color:#0369a1\">Post &amp; Co</p>"));
        // Nothing but a colour gets into the styles.
        let odd = Brand { color: "red;background:url(x)".into(), ..brand };
        let (_, _, html) = Mail::Test.render_branded(Language::En, &odd);
        assert!(!html.contains("url(x)"));
        let (_, plain, _) = Mail::SendCode { code: "123456".into() }.render(Language::En);
        assert!(plain.contains("\n\n123456\n\n"));
    }
}

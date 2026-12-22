//! The Gizlet Store on the device: browsing gizlet.io's public API, and
//! installing, updating and removing gizlets from it. Shared by the launcher's
//! Store page and `gizlet store`.
//!
//! Its lists and search show apps and services. A gizlet's key is a GitHub
//! repository (`github.com/<owner>/<repo>`) or, for a hosted gizlet, which its
//! developer publishes by uploading packages to gizlet.io, `gizlet.io/<owner>/<slug>`
//! ([`is_repo`]). Either, or a short link id (`gizlet.io/<id>`), also opens gizlets
//! that do not appear in the lists.
//!
//! Browsing needs no account: every request is to the public API. Package
//! downloads from the official site name the device, and once it signs in to
//! gizlet.io, its account too, so they count toward that account's Fame
//! ([`account`]). Store metadata and artwork share a reqwest client. `curl`
//! downloads packages beside the library. A package is resumed after a
//! dropped connection, checked against the sha256 the API named, and
//! installed by [`Library::install`]. The repository it came from (its key,
//! `gizlet.io/...` for a hosted gizlet whichever site the device uses) is recorded
//! in `<prefix>/device/store/origins.json`, so update checks and the channel know
//! which Store entry to ask.
//!
//! An install of an app ID that is already installed replaces it, whatever it
//! came from: another repository, a file, or the same repository. Every
//! profile's saves and data of it stay, and the install overwrites its origin
//! record (a file install removes it). Only the kind must match: an app does not
//! replace a service with its ID, or the reverse.
//!
//! Each gizlet from the Store follows a [`Channel`], recorded with its origin
//! for the whole device: stable releases, or development ones (a version with a
//! prerelease part, such as `0.2.3-dev.41`) too. Installs, update checks and
//! the lists name it; switching back to stable may offer an older version.

mod account;

pub use account::{is_device_id, Account, DeviceCode, DeviceInfo, LanGateway, CLIENT_ID};

use crate::apps::{self, App, Kind, Library};
use crate::sites;
use crate::write_atomic;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{
    atomic::{AtomicU64, AtomicU8, Ordering},
    Arc, OnceLock,
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const JSON_LIMIT: u64 = 4 * 1024 * 1024;
const IMAGE_LIMIT: u64 = 4 * 1024 * 1024;
// Match MAX_PACKAGE_BYTES in the Store API for each native package.
const PACKAGE_LIMIT: u64 = 2 * 1024 * 1024 * 1024;
/// Store art kept on the card; the least recently used goes first.
const CACHE_LIMIT: u64 = 32 * 1024 * 1024;
/// Run `prune()` on the first cached download per process (to enforce `CACHE_LIMIT`
/// across restarts) and thereafter at most once per 4 MiB of newly cached Store art.
const PRUNE_EVERY_BYTES: u64 = 4 * 1024 * 1024;
const MAX_REDIRECTS: usize = 3;
/// In the Store's folder: the minimums the last update check named ([`Store::minimums`]).
const MINIMUMS: &str = "unprivileged.json";

static IMAGE_BYTES_SINCE_PRUNE: AtomicU64 = AtomicU64::new(PRUNE_EVERY_BYTES);

/// Why a store request failed.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub enum Error {
    Cancelled,
    /// No network, or the server could not be reached.
    Offline,
    /// The API answered with an error: its code and message.
    Api { status: u16, code: String, message: String },
    /// The app is installed from another repository or as a file, so the Store does not follow a channel for it.
    OtherSource { id: String, from: Option<String> },
    /// A single-DLC download failed because the installed base package is outdated and its old DLC pack is gone.
    UpdateGameRequired { id: String, asset: String },
    /// Unpacking a dropped `.gzl` requires missing runtime(s) that could not be fetched while offline.
    MissingRuntimeOffline { runtimes: Vec<String>, detail: String },
    Other(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Cancelled => f.write_str("download cancelled"),
            Error::Offline => f.write_str("cannot reach gizlet.io; check the network"),
            Error::Api { message, .. } => f.write_str(message),
            Error::OtherSource { id, from: Some(repo) } => write!(f, "{id} is installed from {repo}"),
            Error::OtherSource { id, from: None } => write!(f, "{id} is installed from a file"),
            Error::UpdateGameRequired { id, asset } => {
                write!(f, "update {id} first before downloading asset '{asset}' (its old asset pack is no longer available)")
            }
            Error::MissingRuntimeOffline { runtimes, detail } => {
                write!(f, "missing required runtime(s) ({}): {detail}", runtimes.join(", "))
            }
            Error::Other(message) => f.write_str(message),
        }
    }
}

impl Error {
    /// The API's error code, when it answered with one.
    pub fn code(&self) -> Option<&str> {
        match self {
            Error::Api { code, .. } => Some(code),
            _ => None,
        }
    }
}

fn other(e: impl std::fmt::Display) -> Error {
    Error::Other(e.to_string())
}

/// Which releases of a gizlet the device follows. Stable is the default, and
/// what every request names when it names none.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Channel {
    #[default]
    Stable,
    /// Development releases too: the highest version, a stable one when it is higher.
    Dev,
}

impl Channel {
    /// The channel of a release by its version: a prerelease part (after `-`, before any `+build`) is dev.
    pub fn of(version: &str) -> Channel {
        let version = version.strip_prefix('v').unwrap_or(version);
        if version.split('+').next().unwrap_or(version).contains('-') { Channel::Dev } else { Channel::Stable }
    }

    pub fn parse(text: &str) -> Option<Channel> {
        match text {
            "stable" => Some(Channel::Stable),
            "dev" => Some(Channel::Dev),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Channel::Stable => "stable",
            Channel::Dev => "dev",
        }
    }

    /// The query parameter that asks for it; none for stable, as before channels.
    fn query(self) -> &'static str {
        match self {
            Channel::Stable => "",
            Channel::Dev => "&channel=dev",
        }
    }
}

impl std::fmt::Display for Channel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A channel another launcher may name in a way this one does not know reads as stable,
/// so the file it is in still reads.
impl<'de> Deserialize<'de> for Channel {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = serde_json::Value::deserialize(deserializer)?;
        Ok(value.as_str().and_then(Channel::parse).unwrap_or_default())
    }
}

/// Orders two gizlet versions as the Store does (`compareVersions` in gizlet.io's
/// `src/schema.ts`): any number of numeric parts, then a release above its
/// prereleases, whose identifiers compare as SemVer's do. A leading `v` and
/// `+build` are ignored.
pub fn compare_versions(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    fn split(v: &str) -> (Vec<u64>, Option<Vec<&str>>) {
        let v = v.strip_prefix('v').unwrap_or(v);
        let v = v.split('+').next().unwrap_or(v);
        let (core, pre) = match v.split_once('-') {
            Some((core, pre)) => (core, Some(pre.split('.').collect())),
            None => (v, None),
        };
        // Like JavaScript's parseInt: the leading digits, or 0.
        let number = |part: &str| {
            let digits: String = part.chars().take_while(char::is_ascii_digit).collect();
            digits.parse::<u64>().unwrap_or(if digits.is_empty() { 0 } else { u64::MAX })
        };
        (core.split('.').map(number).collect(), pre)
    }
    let (x_core, x_pre) = split(a);
    let (y_core, y_pre) = split(b);
    for i in 0..x_core.len().max(y_core.len()) {
        match x_core.get(i).unwrap_or(&0).cmp(y_core.get(i).unwrap_or(&0)) {
            Ordering::Equal => {}
            other => return other,
        }
    }
    // A release ranks above its prereleases.
    let (x_pre, y_pre) = match (x_pre, y_pre) {
        (None, None) => return Ordering::Equal,
        (None, Some(_)) => return Ordering::Greater,
        (Some(_), None) => return Ordering::Less,
        (Some(x), Some(y)) => (x, y),
    };
    let numeric = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    for i in 0..x_pre.len().max(y_pre.len()) {
        let (Some(p), Some(q)) = (x_pre.get(i), y_pre.get(i)) else {
            return if x_pre.len() < y_pre.len() { Ordering::Less } else { Ordering::Greater };
        };
        if p == q {
            continue;
        }
        // Numeric identifiers compare as numbers and rank below alphanumeric ones.
        return match (numeric(p), numeric(q)) {
            (true, true) => {
                let (p_trim, q_trim) = (p.trim_start_matches('0'), q.trim_start_matches('0'));
                p_trim.len().cmp(&q_trim.len()).then_with(|| p_trim.cmp(q_trim)).then_with(|| p.cmp(q))
            }
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            (false, false) => p.cmp(q),
        };
    }
    Ordering::Equal
}

/// A gizlet's newest release on one channel.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelRelease {
    pub version: String,
    #[serde(default)]
    pub tag: String,
    #[serde(default)]
    pub published_at: Option<String>,
}

/// What each channel offers of a gizlet; servers before 2.5 do not say.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Channels {
    /// Its newest stable release, if it has one.
    #[serde(default)]
    pub stable: Option<ChannelRelease>,
    /// Its newest development release, while it is newer than every stable one.
    #[serde(default)]
    pub dev: Option<ChannelRelease>,
}

impl Channels {
    /// It has development releases and no stable one yet.
    pub fn dev_only(&self) -> bool {
        self.stable.is_none() && self.dev.is_some()
    }

    /// The version `channel` installs: the newest stable one, or on dev the highest of both.
    pub fn version(&self, channel: Channel) -> Option<&str> {
        let stable = self.stable.as_ref().map(|r| r.version.as_str());
        match channel {
            Channel::Stable => stable,
            Channel::Dev => self.dev.as_ref().map(|r| r.version.as_str()).or(stable),
        }
    }
}

/// Whether a package reported `current` on `channel` is keeping a dev build because
/// the gizlet has no stable release yet. Checks Store `channels.stable` instead of
/// inferring stability from `-dev.N` in the version string, because `stable_tag` can
/// explicitly point to a `vX.Y.Z-dev.N` build.
pub fn keeps_dev_notice(channel: Channel, channels: Option<&Channels>) -> bool {
    channel == Channel::Stable && channels.is_some_and(|c| c.stable.is_none())
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Rating {
    pub average: Option<f32>,
    #[serde(default)]
    pub count: u32,
}

/// A gizlet as lists show it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Summary {
    pub repo: String,
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub names: BTreeMap<String, String>,
    pub description: Option<String>,
    #[serde(default)]
    pub descriptions: BTreeMap<String, String>,
    #[serde(default = "app_kind")]
    pub kind: String,
    pub category: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    pub color: Option<String>,
    pub license: Option<String>,
    pub device_icon_url: Option<String>,
    pub device_cover_url: Option<String>,
    pub version: Option<String>,
    #[serde(default)]
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
    #[serde(default)]
    pub downloads: u64,
    #[serde(default)]
    pub marks: Vec<String>,
    /// Independent curator flag (`gizlets.awesome`); distinct from `visibility` and `marks`.
    #[serde(default)]
    pub awesome: bool,
    /// Official catalog curation flag (`gizlets.curated`) distinguishing official platform entries from user uploads.
    #[serde(default)]
    pub curated: bool,
    /// Independent curator flag (`gizlets.hero`) for Store hero carousels; distinct from `awesome`.
    #[serde(default)]
    pub hero: bool,
    #[serde(default)]
    pub rating: Rating,
    /// How many people like it, and comments on its page on the web.
    #[serde(default)]
    pub likes: u64,
    #[serde(default)]
    pub comments: u64,
    /// Cumulative Fame supplied by the Store, including past seasons. Servers before 2.3 omit it.
    #[serde(default)]
    pub fame: u64,
    /// Its page on the web, where people like it and comment on it.
    #[serde(default)]
    pub share_url: Option<String>,
    #[serde(default = "listed")]
    pub visibility: String,
    /// What each channel offers; the lists say so when they are asked for dev too.
    #[serde(default)]
    pub channels: Option<Channels>,
    /// A service's declared kernel capabilities, when gizlet.io says; the
    /// confirmation before installing it lists them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<Vec<String>>,
    /// Schema 3 runtime platform (`native`, `portmaster`, `nes`, ...) for `kind = "app"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    /// What an app may ask of the root side once a profile grants it, each one of
    /// [`crate::permissions::Permission`]'s IDs; its page lists them before it is installed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permissions: Vec<String>,
}

fn app_kind() -> String {
    "app".into()
}

/// A string that may be null, as an empty one.
fn null_as_empty<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    Ok(Option::<String>::deserialize(deserializer)?.unwrap_or_default())
}

fn listed() -> String {
    "listed".into()
}

impl Summary {
    pub fn name_for(&self, lang: &str) -> &str {
        localized(&self.names, lang).unwrap_or(&self.name)
    }

    pub fn description_for(&self, lang: &str) -> Option<&str> {
        localized(&self.descriptions, lang).or(self.description.as_deref())
    }

    pub fn is_service(&self) -> bool {
        self.kind == "service"
    }

    pub fn is_runtime(&self) -> bool {
        self.kind == "runtime"
    }

    /// Installable by link, but not approved for the lists.
    pub fn is_unlisted(&self) -> bool {
        self.visibility != "listed"
    }

    /// It has only development releases: installing it follows the dev channel.
    pub fn dev_only(&self) -> bool {
        self.channels.as_ref().is_some_and(Channels::dev_only)
    }

    /// The permissions an app declares that this launcher knows, each once; none for a
    /// service or a runtime, which cannot have them.
    pub fn declared_permissions(&self) -> Vec<crate::permissions::Permission> {
        if self.kind != "app" {
            return Vec::new();
        }
        crate::permissions::parse_all(&self.permissions)
    }

    pub fn rgb(&self) -> Option<[u8; 3]> {
        self.color.as_deref().and_then(parse_rgb)
    }
}

fn localized<'a>(map: &'a BTreeMap<String, String>, lang: &str) -> Option<&'a str> {
    let base = lang.split('-').next().unwrap_or(lang);
    map.get(lang).or_else(|| map.iter().find(|(k, _)| k.split('-').next() == Some(base)).map(|(_, v)| v)).map(String::as_str)
}

pub fn parse_rgb(hex: &str) -> Option<[u8; 3]> {
    let hex = hex.strip_prefix('#')?;
    if hex.len() != 6 {
        return None;
    }
    let n = u32::from_str_radix(hex, 16).ok()?;
    Some([(n >> 16) as u8, (n >> 8) as u8, n as u8])
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Control {
    pub button: String,
    pub action: String,
    #[serde(default)]
    pub actions: BTreeMap<String, String>,
}

impl Control {
    pub fn action_for(&self, lang: &str) -> &str {
        localized(&self.actions, lang).unwrap_or(&self.action)
    }
}

fn default_true() -> bool {
    true
}

/// One asset slot referenced by a Schema 4 or Schema 5 Store package.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct AssetSpec {
    pub name: String,
    #[serde(default, deserialize_with = "null_as_empty")]
    pub mount: String,
    #[serde(default)]
    pub kind: apps::AssetKind,
    #[serde(default = "default_true")]
    pub download: bool,
    #[serde(default = "default_true")]
    pub required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub titles: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    pub size: Option<u64>,
    pub sha256: Option<String>,
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub detect: Vec<apps::DetectRule>,
}

impl AssetSpec {
    /// Localized display label for this slot, falling back to `title` and then `name`.
    pub fn title_for(&self, lang: &str) -> &str {
        localized(&self.titles, lang)
            .or(self.title.as_deref().filter(|s| !s.trim().is_empty()))
            .unwrap_or(&self.name)
    }

    /// True when this slot requires user-provided local storage files (`download == false && required == true`).
    pub fn requires_local(&self) -> bool {
        !self.download && self.required
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Package {
    pub file: String,
    pub target: String,
    pub tier: String,
    pub size: Option<u64>,
    pub sha256: Option<String>,
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assets: Option<Vec<AssetSpec>>,
}

impl Package {
    /// Required local-only (`download == false && required == true`) asset slots for this package.
    pub fn required_local_assets(&self) -> impl Iterator<Item = &AssetSpec> {
        self.assets.iter().flatten().filter(|asset| asset.requires_local())
    }

    /// Total compressed download size of this `.gzl` plus required hosted `.gzla` asset packs.
    /// Local-only (`download = false`) and optional (`required = false`) DLC slots contribute 0 B.
    pub fn total_size(&self) -> Option<u64> {
        let mut total = self.size?;
        if let Some(assets) = &self.assets {
            for asset in assets {
                if asset.download && asset.required {
                    total = total.checked_add(asset.size?)?;
                }
            }
        }
        Some(total)
    }
}

/// A gizlet's page.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Detail {
    #[serde(flatten)]
    pub summary: Summary,
    #[serde(default)]
    pub owner: String,
    #[serde(default)]
    pub device_screenshots: Vec<String>,
    #[serde(default)]
    pub controls: Vec<Control>,
    #[serde(default)]
    pub packages: Vec<Package>,
    /// Who made it, as GitHub describes them; servers before 2.3 do not say.
    #[serde(default)]
    pub developer: Option<Developer>,
    /// Its own links (gizlet.toml `[links]`), by kind: website, x, discord, ...
    #[serde(default)]
    pub links: BTreeMap<String, String>,
    #[serde(default)]
    pub github_url: Option<String>,
    #[serde(default)]
    pub private: bool,
}

impl Detail {
    /// The package this device would install from the shown release, if any.
    pub fn package_here(&self) -> Option<&Package> {
        package_for(&self.packages, &apps::device_target(), &apps::device_tier())
    }

    /// Where to follow it from a phone: its page on the web (to like it and comment), its
    /// developer on GitHub, its own links and then its developer's, each once.
    pub fn follow_links(&self) -> Vec<Link> {
        let mut out: Vec<Link> = Vec::new();
        if let Some(url) = self.summary.share_url.as_ref().filter(|u| !u.is_empty()) {
            out.push(Link { kind: "community".into(), name: String::new(), url: url.clone(), shown: shown(url) });
        }
        if let Some(d) = self.developer.as_ref().filter(|d| !d.github_url.is_empty()) {
            out.push(Link { kind: "github".into(), name: "GitHub".into(), url: d.github_url.clone(), shown: shown(&d.github_url) });
        }
        // The gizlet's website first, then its other links in the order the store shows them.
        for kind in LINK_ORDER {
            if let Some(url) = self.links.get(*kind) {
                out.push(Link { kind: (*kind).into(), name: link_name(kind).into(), url: url.clone(), shown: shown(url) });
            }
        }
        out.extend(self.developer.iter().flat_map(|d| d.links.iter().cloned()));
        let mut seen = std::collections::HashSet::new();
        out.retain(|l| seen.insert(same_url(&l.url)));
        out.truncate(MAX_FOLLOW_LINKS);
        out
    }
}

const MAX_FOLLOW_LINKS: usize = 8;

/// The kinds of links gizlet.toml names, in the order the store shows them.
const LINK_ORDER: &[&str] = &[
    "website", "x", "bluesky", "mastodon", "youtube", "twitch", "discord", "bilibili", "weibo", "xiaohongshu", "itch", "steam", "patreon", "kofi", "afdian",
];

fn link_name(kind: &str) -> &'static str {
    match kind {
        "x" => "X",
        "bluesky" => "Bluesky",
        "mastodon" => "Mastodon",
        "youtube" => "YouTube",
        "twitch" => "Twitch",
        "discord" => "Discord",
        "bilibili" => "Bilibili",
        "weibo" => "Weibo",
        "xiaohongshu" => "小红书",
        "itch" => "itch.io",
        "steam" => "Steam",
        "patreon" => "Patreon",
        "kofi" => "Ko-fi",
        "afdian" => "爱发电",
        _ => "Website",
    }
}

/// A URL as people read it: no scheme, `www.` or trailing slash.
fn shown(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let rest = match rest.get(..4) {
        Some(www) if www.eq_ignore_ascii_case("www.") => &rest[4..],
        _ => rest,
    };
    rest.trim_end_matches('/').to_string()
}

/// A URL as two links to the same place share it: its host in lowercase, its path and query as they are.
fn same_url(url: &str) -> String {
    let url = shown(url);
    match url.split_once('/') {
        Some((host, rest)) => format!("{}/{rest}", host.to_lowercase()),
        None => url.to_lowercase(),
    }
}

/// Who made a gizlet: the owner of its repository, as their GitHub profile describes them.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Developer {
    pub login: String,
    pub name: Option<String>,
    pub bio: Option<String>,
    /// `user` or `organization`.
    pub kind: Option<String>,
    pub followers: Option<u64>,
    /// Empty for a hosted gizlet's developer without a GitHub profile.
    #[serde(default, deserialize_with = "null_as_empty")]
    pub github_url: String,
    pub page_url: Option<String>,
    /// A 128×128 PNG.
    pub avatar_url: Option<String>,
    #[serde(default)]
    pub links: Vec<Link>,
}

impl Developer {
    pub fn display_name(&self) -> &str {
        self.name.as_deref().filter(|n| !n.is_empty()).unwrap_or(&self.login)
    }
}

/// A link to follow: what it is (`website`, `x`, ..., or `community` for the gizlet's own page,
/// to like it and comment), its name, where it goes and that shortened for reading.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Link {
    pub kind: String,
    #[serde(default)]
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub shown: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Section {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub titles: BTreeMap<String, String>,
    #[serde(default)]
    pub layout: String,
    pub gizlets: Vec<Summary>,
}

impl Section {
    pub fn title_for(&self, lang: &str) -> &str {
        localized(&self.titles, lang).unwrap_or(&self.title)
    }
}

/// The Store's home: a hero row and the sections below it.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Featured {
    #[serde(default)]
    pub hero: Vec<Summary>,
    #[serde(default)]
    pub sections: Vec<Section>,
    /// Per-platform counts of `awesome = true` listed gizlets (13 game platforms + `"service"`).
    #[serde(default)]
    pub platform_awesome_counts: BTreeMap<String, usize>,
}

/// Sort order for [`Store::list_gizlets`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CatalogSort {
    #[default]
    Fame,
    Downloads,
    Newest,
    Updated,
    Default,
}

impl CatalogSort {
    pub fn as_str(self) -> &'static str {
        match self {
            CatalogSort::Fame => "fame",
            CatalogSort::Downloads => "downloads",
            CatalogSort::Newest => "newest",
            CatalogSort::Updated => "updated",
            CatalogSort::Default => "default",
        }
    }
}

/// Filter parameters for [`Store::list_gizlets`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogQuery {
    pub awesome: Option<bool>,
    pub hero: Option<bool>,
    pub kind: Option<String>,
    pub category: Option<String>,
    pub platform: Option<String>,
    pub sort: CatalogSort,
    pub tags: Vec<String>,
    pub limit: usize,
}

impl Default for CatalogQuery {
    fn default() -> Self {
        Self {
            awesome: None,
            hero: None,
            kind: None,
            category: None,
            platform: None,
            sort: CatalogSort::Fame,
            tags: Vec::new(),
            limit: 24,
        }
    }
}

/// One listed official runtime from `GET /api/v1/runtimes`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RuntimeCatalogEntry {
    pub repo: String,
    #[serde(default)]
    pub repository_id: Option<u64>,
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub names: BTreeMap<String, String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub descriptions: BTreeMap<String, String>,
    #[serde(default)]
    pub color: Option<String>,
    #[serde(default)]
    pub license: Option<String>,
    pub version: String,
    #[serde(default)]
    pub tag: String,
    #[serde(default)]
    pub updated_at: Option<String>,
    pub package: Package,
    #[serde(default)]
    pub channels: Option<Channels>,
}

impl RuntimeCatalogEntry {
    pub fn name_for(&self, lang: &str) -> &str {
        localized(&self.names, lang).unwrap_or(&self.name)
    }

    pub fn description_for(&self, lang: &str) -> Option<&str> {
        localized(&self.descriptions, lang).or(self.description.as_deref())
    }
}

/// The two independent shelves returned by the Store bootstrap request.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoreHome {
    pub etag: Option<String>,
    #[serde(skip)]
    pub revalidated: bool,
    pub featured: CatalogPage,
    pub hero: CatalogPage,
    pub counts: BTreeMap<String, usize>,
}

#[derive(Deserialize)]
struct WirePage {
    gizlets: Vec<Summary>,
    next_cursor: Option<String>,
    compat: Option<String>,
}

impl WirePage {
    fn into_page(self) -> CatalogPage {
        let mut seen = HashSet::new();
        CatalogPage {
            gizlets: self.gizlets.into_iter().filter(|g| !g.is_runtime() && seen.insert(g.repo.to_ascii_lowercase())).collect(),
            next_cursors: vec![self.next_cursor.filter(|c| !c.is_empty())],
        }
    }
}

/// One page of listed gizlets for a Store category + optional platform across
/// all compatible device targets, merged and ranked by the unified `default` score.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CatalogPage {
    pub gizlets: Vec<Summary>,
    /// One cursor for the server-side union, or one per target in [`apps::device_targets`]
    /// order on older servers. Keep the shape when resuming cached pages.
    #[serde(default)]
    pub next_cursors: Vec<Option<String>>,
}

const MS_PER_DAY: f64 = 86_400_000.0;

/// Parses an ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SS[.sss]Z`) into Unix epoch milliseconds.
pub fn parse_iso_ms(s: &str) -> Option<i64> {
    let s = s.trim().strip_suffix('Z')?;
    let (date, time) = s.split_once('T')?;
    let mut d = date.split('-');
    let year: i64 = d.next()?.parse().ok()?;
    let month: u32 = d.next()?.parse().ok()?;
    let day: u32 = d.next()?.parse().ok()?;
    if d.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let (hms, frac) = match time.split_once('.') {
        Some((h, f)) => (h, Some(f)),
        None => (time, None),
    };
    let mut t = hms.split(':');
    let hour: u32 = t.next()?.parse().ok()?;
    let min: u32 = t.next()?.parse().ok()?;
    let sec: u32 = t.next()?.parse().ok()?;
    if t.next().is_some() || hour > 23 || min > 59 || sec > 59 {
        return None;
    }
    let ms: i64 = match frac {
        Some(f) if !f.is_empty() && f.bytes().all(|b| b.is_ascii_digit()) => {
            let mut val = 0i64;
            let bytes = f.as_bytes();
            for i in 0..3 {
                val = val * 10 + i64::from(bytes.get(i).copied().map(|b| b - b'0').unwrap_or(0));
            }
            val
        }
        Some(_) => return None,
        None => 0,
    };
    // Howard Hinnant's civil-from-days inverse (days since 1970-01-01).
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + u64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;
    let secs = days.checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3_600 + i64::from(min) * 60 + i64::from(sec))?;
    secs.checked_mul(1_000)?.checked_add(ms)
}

fn now_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

/// Unified `default` ranking score matching gizlet.io (`src/db.ts`):
/// `100 * flame / (flame + 200) + 30 / (1 + age_days / 7) + 8 / (1 + update_days / 3)`.
/// When `created_at` is absent (older server or legacy cache), the new-launch term is 0.
pub fn default_score_at(g: &Summary, now_ms: i64) -> f64 {
    let f = g.fame as f64;
    let fame_pts = 100.0 * f / (f + 200.0);
    let new_pts = g
        .created_at
        .as_deref()
        .and_then(parse_iso_ms)
        .map(|created| {
            let age_days = ((now_ms - created).max(0) as f64) / MS_PER_DAY;
            30.0 / (1.0 + age_days / 7.0)
        })
        .unwrap_or(0.0);
    let upd_pts = g
        .updated_at
        .as_deref()
        .and_then(parse_iso_ms)
        .map(|updated| {
            let upd_days = ((now_ms - updated).max(0) as f64) / MS_PER_DAY;
            8.0 / (1.0 + upd_days / 3.0)
        })
        .unwrap_or(0.0);
    fame_pts + new_pts + upd_pts
}

/// Orders Store summaries by the unified `default` score descending at `now_ms`,
/// breaking ties by `fame` descending, `updated_at` descending, and `repo` ascending.
pub fn sort_by_default_at(items: &mut [Summary], now_ms: i64) {
    items.sort_unstable_by(|a, b| {
        default_score_at(b, now_ms)
            .total_cmp(&default_score_at(a, now_ms))
            .then_with(|| b.fame.cmp(&a.fame))
            .then_with(|| b.updated_at.cmp(&a.updated_at))
            .then_with(|| a.repo.cmp(&b.repo))
    });
}

/// Orders Store summaries by the unified `default` score descending using the current wall clock.
pub fn sort_by_default(items: &mut [Summary]) {
    sort_by_default_at(items, now_epoch_ms());
}

/// Orders Store catalog items according to `sort` (used after multi-target merges and pagination).
pub fn sort_by_catalog_sort(items: &mut [Summary], sort: CatalogSort) {
    match sort {
        CatalogSort::Fame => items.sort_by(|a, b| b.fame.cmp(&a.fame).then_with(|| a.repo.cmp(&b.repo))),
        CatalogSort::Downloads => items.sort_by(|a, b| {
            b.downloads.cmp(&a.downloads).then_with(|| b.fame.cmp(&a.fame)).then_with(|| a.repo.cmp(&b.repo))
        }),
        CatalogSort::Newest => items.sort_by(|a, b| {
            let ta = a.created_at.as_deref().and_then(parse_iso_ms).unwrap_or(0);
            let tb = b.created_at.as_deref().and_then(parse_iso_ms).unwrap_or(0);
            tb.cmp(&ta).then_with(|| b.fame.cmp(&a.fame))
        }),
        CatalogSort::Updated => items.sort_by(|a, b| {
            let ta = a.updated_at.as_deref().and_then(parse_iso_ms).unwrap_or(0);
            let tb = b.updated_at.as_deref().and_then(parse_iso_ms).unwrap_or(0);
            tb.cmp(&ta).then_with(|| b.fame.cmp(&a.fame))
        }),
        CatalogSort::Default => sort_by_default(items),
    }
}

impl CatalogPage {
    pub fn has_more(&self) -> bool {
        self.next_cursors.iter().any(|c| c.as_deref().is_some_and(|s| !s.is_empty()))
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct RuntimePackage {
    pub repo: String,
    #[serde(default)]
    pub repository_id: Option<u64>,
    pub id: String,
    pub version: String,
    #[serde(default)]
    pub tag: String,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub size: Option<u64>,
    #[serde(default)]
    pub channel: Option<Channel>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Offer {
    pub repo: String,
    /// GitHub's id for the repository, which a later owner of its path never has; for a hosted
    /// gizlet, Gizlet's, from 10^12 up.
    pub repository_id: Option<u64>,
    pub id: String,
    pub name: String,
    pub kind: String,
    pub category: Option<String>,
    #[serde(default)]
    pub platform: Option<String>,
    #[serde(default)]
    pub tags: Option<Vec<String>>,
    pub version: String,
    pub tag: String,
    pub package: Package,
    #[serde(default)]
    pub runtimes: Vec<RuntimePackage>,
}

/// What `/v1/updates` says about one installed app, service, or runtime.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct UpdateStatus {
    pub repo: String,
    pub repository_id: Option<u64>,
    pub id: String,
    pub installed: String,
    pub status: String,
    pub version: Option<String>,
    pub tag: Option<String>,
    pub kind: Option<String>,
    pub category: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    pub name: Option<String>,
    #[serde(default)]
    pub names: BTreeMap<String, String>,
    pub color: Option<String>,
    pub device_icon_url: Option<String>,
    pub package: Option<Package>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub runtimes: Vec<RuntimePackage>,
    /// The update is older than what is installed: back to stable from a development release.
    #[serde(default)]
    pub downgrade: bool,
    /// The channel it was asked on, which the server echoes; servers before 2.5 do not.
    #[serde(default)]
    pub channel: Option<Channel>,
    /// The lowest version of it that runs without root, for gizlets that needed root before
    /// Gizlet OS ran apps and services as their own users; servers that do not know say nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_unprivileged: Option<String>,
}

/// The lowest version of an installed gizlet that runs without root, as the last update check
/// named it, and the Store entry it was named for.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Minimum {
    pub repo: String,
    pub version: String,
}

/// Whether a gizlet at version `installed` needs an update to run without root: it is below
/// `min_unprivileged`, compared as [`compare_versions`] does.
pub fn needs_update(installed: &str, min_unprivileged: Option<&str>) -> bool {
    min_unprivileged.map(str::trim).is_some_and(|min| !min.is_empty() && compare_versions(installed, min) == std::cmp::Ordering::Less)
}

/// The minimums an update check named, by app or service ID.
pub fn minimums_of(statuses: &[UpdateStatus]) -> BTreeMap<String, Minimum> {
    statuses
        .iter()
        .filter_map(|status| {
            let version = status.min_unprivileged.as_deref()?.trim();
            (!version.is_empty()).then(|| (status.id.clone(), Minimum { repo: status.repo.clone(), version: version.to_owned() }))
        })
        .collect()
}

impl UpdateStatus {
    pub fn has_update(&self) -> bool {
        self.status == "update" && self.package.is_some()
    }

    /// Whether this entry describes a shared runtime (`kind = "runtime"`).
    pub fn is_runtime(&self) -> bool {
        self.kind.as_deref() == Some("runtime")
    }

    /// The installed version is below the lowest one that runs without root.
    pub fn needs_update(&self) -> bool {
        needs_update(&self.installed, self.min_unprivileged.as_deref())
    }

    /// The update goes back to an older, stable release.
    pub fn is_downgrade(&self) -> bool {
        self.downgrade
            || self.version.as_deref().is_some_and(|v| compare_versions(v, &self.installed) == std::cmp::Ordering::Less)
    }

    pub fn name_for(&self, lang: &str) -> &str {
        localized(&self.names, lang).or(self.name.as_deref()).unwrap_or(&self.id)
    }
}

/// One installed `.gzla` asset pack recorded in `origins.json` and `pending.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginAsset {
    pub name: String,
    #[serde(default, deserialize_with = "null_as_empty")]
    pub mount: String,
    pub sha256: String,
    pub size: u64,
}

/// Where an installed app came from, and the channel it follows.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Origin {
    pub repo: String,
    pub category: Option<String>,
    /// Runtime platform from the Store (`native`, `portmaster`, `nes`, ...), used alongside
    /// `Manifest.platform` so older packages without a manifest platform still classify accurately.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    /// Canonical tags from the Store (`origins.json`), used for offline Library/Services tag filtering.
    /// `None` means Store tag metadata is absent (pre-tags install or older mirror); `Some(vec![])`
    /// means the Store authoritatively reports no tags.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
    /// GitHub's id for `repo` when installed, which update checks send.
    #[serde(default)]
    pub repository_id: Option<u64>,
    pub version: String,
    pub tag: String,
    pub sha256: String,
    /// The channel the device follows for it, for every profile; files from before channels have none: stable.
    #[serde(default)]
    pub channel: Channel,
    /// Shared `.gzla` asset packs installed with a Schema 4 package, for zero-copy reuse on update.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assets: Option<Vec<OriginAsset>>,
    /// Fields a newer launcher wrote, kept as they are when this one rewrites the file.
    #[serde(flatten)]
    pub other: BTreeMap<String, serde_json::Value>,
}

/// An install whose package may be committed before its origin record is
/// changed: the origin `id` takes if the install landed, which it did if the
/// installed package's stamp is no longer `before`.
#[derive(Serialize, Deserialize)]
struct Pending {
    id: String,
    origin: Option<Origin>,
    before: Option<String>,
    #[serde(default)]
    runtime: bool,
}

/// When `id` was installed, as a string that changes with every install
/// (each unpacks its manifest afresh); None when it is not installed.
fn install_stamp(library: &Library, id: &str) -> Option<String> {
    let app = library.get(id).ok()?;
    let since = app.installed.duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default();
    Some(format!("{}.{:09}", since.as_secs(), since.subsec_nanos()))
}

/// Where a package comes from, as the API named it.
#[derive(Clone, Copy)]
struct Source<'a> {
    repo: &'a str,
    category: Option<&'a str>,
    platform: Option<&'a str>,
    tags: Option<&'a [String]>,
    repository_id: Option<u64>,
    id: &'a str,
    kind: Kind,
    /// For an update: the version it replaces, which must still be the installed one.
    replaces: Option<&'a str>,
    version: &'a str,
    tag: &'a str,
    /// The channel it was offered on, which the origin records.
    channel: Channel,
    runtimes: &'a [RuntimePackage],
}

/// The Store package a file on the device is, for [`Store::install_local`]: a desktop
/// Launcher downloaded it from the Store and left it in the card's inbox.
#[derive(Clone, Copy, Debug)]
pub struct LocalSource<'a> {
    pub repo: &'a str,
    pub repository_id: u64,
    pub version: &'a str,
    pub sha256: &'a str,
    pub channel: Channel,
}

/// The Store release a desktop Launcher downloaded a package as, sent with it over Wi-Fi for
/// [`Store::install_file_from`]: an entry of `origins.json`. `tag` is `v<version>` when not named,
/// and `channel` stable.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct FileOrigin {
    pub repo: String,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub platform: Option<String>,
    #[serde(default)]
    pub tags: Option<Vec<String>>,
    #[serde(default)]
    pub repository_id: Option<u64>,
    pub version: String,
    #[serde(default)]
    pub tag: Option<String>,
    pub sha256: String,
    #[serde(default)]
    pub channel: Option<String>,
    #[serde(default)]
    pub assets: Option<Vec<OriginAsset>>,
}

/// Progress of an install: downloading (bytes so far, of total), unpacking (bytes so far, of total), then installing.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub enum Progress {
    Downloading(u64, u64),
    Unpacking(u64, u64),
    Installing,
}

#[derive(Clone, Default)]
pub struct DownloadControl(Arc<AtomicU8>);

impl DownloadControl {
    const DOWNLOADING: u8 = 0;
    const CANCELLED: u8 = 1;
    const INSTALLING: u8 = 2;

    pub fn can_cancel(&self) -> bool {
        self.0.load(Ordering::Acquire) == Self::DOWNLOADING
    }

    pub fn cancel(&self) {
        let _ = self.0.compare_exchange(Self::DOWNLOADING, Self::CANCELLED, Ordering::AcqRel, Ordering::Acquire);
    }

    pub fn cancelled(&self) -> bool {
        self.0.load(Ordering::Acquire) == Self::CANCELLED
    }

    fn begin_install(&self) -> Result<(), Error> {
        self.0.compare_exchange(Self::DOWNLOADING, Self::INSTALLING, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| ()).map_err(|_| Error::Cancelled)
    }
}

/// Error returned by [`Store::unpack_dropped_gzl`] when unpacking a directly dropped `.gzl`
/// package from `/media/tf1/apps/` on first launch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DroppedGzlError {
    /// Required shared runtime/runner packages are missing and could not be fetched (e.g. offline);
    /// the dropped `.gzl` file is preserved untouched so the user can retry once online.
    MissingRuntimeOffline { runtimes: Vec<String>, detail: String },
    /// Verification or installation failed; the dropped `.gzl` file is preserved untouched.
    Failed(String),
}

impl std::fmt::Display for DroppedGzlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DroppedGzlError::MissingRuntimeOffline { runtimes, detail } => write!(
                f,
                "missing required runtime(s) ({}): {detail}",
                runtimes.join(", ")
            ),
            DroppedGzlError::Failed(msg) => f.write_str(msg),
        }
    }
}

/// Removes `origins.json` entries for apps that disappeared from disk (e.g. deleted from PC
/// on TF1), strictly preserving installed services and all profile saves.
///
/// Acquires `device/store/.lock` and `apps/.lock` non-blockingly (in the same order as Store
/// writes) and re-checks disk presence under the locks so concurrent Store installs/updates
/// are never clobbered or misidentified as deleted during replacement.
///
/// Returns `None` if either lock is currently busy (caller should retain the previous index
/// snapshot so a subsequent scan retries), or `Some(pruned)` once reconciliation ran.
pub(crate) fn reconcile_deleted_app_origins(
    library: &Library,
    removed_ids: &[String],
) -> Option<Vec<String>> {
    if removed_ids.is_empty() {
        return Some(Vec::new());
    }
    let store_dir = library.device_dir().join("store");
    let path = store_dir.join("origins.json");
    if !path.is_file() {
        return Some(Vec::new());
    }
    let Ok(store_lock) = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(store_dir.join(".lock"))
    else {
        return None;
    };
    if store_lock.try_lock().is_err() {
        // A Store operation is active; skip reconciliation on this scan so we never race it.
        return None;
    }
    let _lib_lock = library.try_lock_exclusive()?;

    // Re-check disk presence under both locks so an app installed or temporarily swapped
    // concurrently is never pruned from `origins.json`.
    let present_ids = library.installed_ids_unlocked();
    let Ok(bytes) = fs::read(&path) else {
        return Some(Vec::new());
    };
    let Ok(mut origins) = serde_json::from_slice::<BTreeMap<String, Origin>>(&bytes) else {
        return Some(Vec::new());
    };
    let mut pruned = Vec::new();
    for id in removed_ids {
        if present_ids.contains(id) {
            continue;
        }
        if origins.remove(id).is_some() {
            pruned.push(id.clone());
        }
    }
    if !pruned.is_empty() {
        let _ = write_atomic(&path, &serde_json::to_vec_pretty(&origins).unwrap_or_default());
    }
    Some(pruned)
}

/// The Store of one library: its API and its files under `<prefix>/device/store`,
/// shared by every profile like the packages.
#[derive(Clone)]
pub struct Store {
    api: Option<String>,
    prefix: PathBuf,
    dir: PathBuf,
    tf1: Option<crate::storage_v2::Tf1Volume>,
    control: Option<DownloadControl>,
}

impl Store {
    /// The Store for `library`; uses the device's current site (`sites::current`).
    pub fn new(library: &Library) -> Store {
        Store {
            api: None,
            prefix: library.prefix().into(),
            dir: library.device_dir().join("store"),
            tf1: library.tf1().cloned(),
            control: None,
        }
    }

    /// Directory where bulk `.gzl` / `.gzla` archives are downloaded and staged before install.
    /// Uses TF1 `p4` when active so multi-GiB packages are never bounded by the capped `p3` ext4
    /// system partition; credentials (`session`, `account.json`, `lan-key`) and `origins.json`
    /// remain on `p3`.
    pub fn downloads_dir(&self) -> PathBuf {
        match &self.tf1 {
            Some(tf1) => tf1.staging_root().join("store-downloads"),
            None => self.dir.join("downloads"),
        }
    }

    fn wifi_staging_dir(&self) -> PathBuf {
        match &self.tf1 {
            Some(tf1) => tf1.staging_root().join("store-wifi"),
            None => self.dir.join("wifi"),
        }
    }

    #[doc(hidden)]
    pub fn with_api(library: &Library, api: &str) -> Store {
        Store { api: Some(api.trim_end_matches('/').into()), ..Self::new(library) }
    }

    /// Resolved Store API base URL for this library's current site.
    pub fn api_url(&self) -> String {
        self.api().into_owned()
    }

    /// Resolved asset URL after rewriting official site asset paths to the active mirror.
    pub fn resolved_asset_url(&self, url: &str) -> String {
        self.asset_url(url).into_owned()
    }

    fn api(&self) -> Cow<'_, str> {
        if let Some(api) = self.api.as_deref() {
            return Cow::Borrowed(api);
        }
        Cow::Owned(format!("{}/api", sites::current(&self.prefix).origin()))
    }

    fn anonymous_device_headers(&self, url: &str) -> Vec<(String, String)> {
        let api = self.api();
        let api_origin = sites::origin_of(&api);
        if api_origin.is_empty() || sites::origin_of(url) != api_origin {
            return Vec::new();
        }
        match self.device_id() {
            Ok(id) => vec![("x-gizlet-device".into(), id)],
            Err(_) => Vec::new(),
        }
    }

    fn get_json(&self, url: &str, limit: u64) -> Result<Vec<u8>, Error> {
        let (status, out) = http_exchange_with(
            reqwest::Method::GET,
            url,
            Some("application/json"),
            self.anonymous_device_headers(url),
            None,
            limit,
            Duration::from_secs(30),
            true,
        )?;
        json_status(status, out)
    }

    fn get_many_json(&self, urls: &[String], limit: u64) -> Vec<Result<Vec<u8>, Error>> {
        if urls.len() <= 1 {
            return urls.iter().map(|u| self.get_json(u, limit)).collect();
        }
        let api = self.api();
        let api_origin = sites::origin_of(&api);
        let device_id = (!api_origin.is_empty())
            .then(|| self.device_id().ok())
            .flatten();
        let headers_per_url: Vec<Vec<(String, String)>> = urls
            .iter()
            .map(|url| {
                if let Some(id) = device_id.as_ref().filter(|_| sites::origin_of(url) == api_origin) {
                    vec![("x-gizlet-device".into(), id.clone())]
                } else {
                    Vec::new()
                }
            })
            .collect();
        get_many(urls, &headers_per_url, limit)
    }

    fn post_json(&self, url: &str, body: &str, limit: u64) -> Result<Vec<u8>, Error> {
        let (status, out) = http_exchange_with(
            reqwest::Method::POST,
            url,
            Some("application/json"),
            self.anonymous_device_headers(url),
            Some(body.to_string()),
            limit,
            Duration::from_secs(30),
            true,
        )?;
        json_status(status, out)
    }

    fn asset_url<'a>(&self, url: &'a str) -> Cow<'a, str> {
        if url.starts_with('/') {
            let api = self.api();
            let base = api.strip_suffix("/api").unwrap_or(&api);
            return Cow::Owned(format!("{base}{url}"));
        }
        if self.api.is_some() || !url.starts_with("https://") {
            return Cow::Borrowed(url);
        }
        let site = sites::current(&self.prefix);
        if let Some(path) = site.asset_path(url) {
            return Cow::Owned(format!("{}{path}", site.origin()));
        }
        Cow::Borrowed(url)
    }

    pub fn with_control(mut self, control: DownloadControl) -> Self {
        self.control = Some(control);
        self
    }

    fn cancelled(&self) -> bool {
        self.control.as_ref().is_some_and(DownloadControl::cancelled)
    }

    fn featured_list_path(&self) -> PathBuf {
        self.dir.join("featured-list.json")
    }

    fn legacy_awesome_path(&self) -> PathBuf {
        self.dir.join("awesome.json")
    }

    fn legacy_featured_path(&self) -> PathBuf {
        self.dir.join("featured.json")
    }

    /// Directory holding persistent JSON caches of Store browse pages, platform
    /// awesome counts, and runtime catalogs (stale-while-revalidate).
    pub fn meta_cache_dir(&self) -> PathBuf {
        self.dir.join("cache-meta")
    }

    fn meta_cache_scope(&self) -> (String, Vec<String>, String) {
        (
            self.api().into_owned(),
            apps::device_targets().iter().map(|s| (*s).to_string()).collect(),
            apps::device_tier(),
        )
    }

    fn load_meta_cache<T: serde::de::DeserializeOwned>(&self, filename: &str) -> Option<T> {
        #[derive(Deserialize)]
        struct Envelope<T> {
            version: u32,
            api: String,
            targets: Vec<String>,
            tier: String,
            data: T,
        }
        let path = self.meta_cache_dir().join(filename);
        let bytes = fs::read(path).ok()?;
        let env: Envelope<T> = serde_json::from_slice(&bytes).ok()?;
        let (api, targets, tier) = self.meta_cache_scope();
        if env.version != 1 || env.api != api || env.targets != targets || env.tier != tier {
            return None;
        }
        Some(env.data)
    }

    fn save_meta_cache<T: Serialize>(&self, filename: &str, data: &T) {
        #[derive(Serialize)]
        struct Envelope<'a, T: Serialize> {
            version: u32,
            api: String,
            targets: Vec<String>,
            tier: String,
            data: &'a T,
        }
        let dir = self.meta_cache_dir();
        if fs::create_dir_all(&dir).is_err() {
            return;
        }
        let (api, targets, tier) = self.meta_cache_scope();
        let env = Envelope { version: 1, api, targets, tier, data };
        let Ok(body) = serde_json::to_vec(&env) else { return };
        let path = dir.join(filename);
        if fs::metadata(&path).is_ok_and(|m| m.len() == body.len() as u64)
            && fs::read(&path).is_ok_and(|old| old == body)
        {
            return;
        }
        if write_atomic(&path, &body).is_ok() {
            prune_meta_cache(&dir, filename);
        }
    }

    /// Loads the cached first browse page for `query` when its API origin,
    /// device targets, and tier still match.
    pub fn load_browse_cache(&self, query: &CatalogQuery) -> Option<CatalogPage> {
        self.load_meta_cache(&browse_cache_filename(query)).or_else(|| {
            // Before server-ranked discovery, Featured and Hero were stored under
            // Fame keys. Keep the offline preview but never send a Fame cursor with default.
            if query.sort != CatalogSort::Default {
                return None;
            }
            let old = CatalogQuery { sort: CatalogSort::Fame, ..query.clone() };
            let mut page: CatalogPage = self.load_meta_cache(&browse_cache_filename(&old))?;
            if query.hero == Some(true) && page.has_more() {
                return None;
            }
            page.next_cursors.clear();
            Some(page)
        })
    }

    /// Persists the first browse page for `query` atomically under `cache-meta/`.
    pub fn save_browse_cache(&self, query: &CatalogQuery, page: &CatalogPage) {
        self.save_meta_cache(&browse_cache_filename(query), page);
    }

    /// Loads cached `platform_awesome_counts` from `cache-meta/platform-counts.json`.
    pub fn load_platform_counts_cache(&self) -> Option<BTreeMap<String, usize>> {
        self.load_meta_cache("platform-counts.json")
    }

    /// Persists `platform_awesome_counts` atomically under `cache-meta/`.
    pub fn save_platform_counts_cache(&self, counts: &BTreeMap<String, usize>) {
        self.save_meta_cache("platform-counts.json", counts);
    }

    /// Loads the cached shared runtime catalog for `channel`.
    pub fn load_runtimes_cache(&self, channel: Channel) -> Option<Vec<RuntimeCatalogEntry>> {
        let name = match channel {
            Channel::Stable => "runtimes-stable.json",
            Channel::Dev => "runtimes-dev.json",
        };
        self.load_meta_cache(name)
    }

    /// Persists the shared runtime catalog for `channel` atomically under `cache-meta/`.
    pub fn save_runtimes_cache(&self, channel: Channel, list: &[RuntimeCatalogEntry]) {
        let name = match channel {
            Channel::Stable => "runtimes-stable.json",
            Channel::Dev => "runtimes-dev.json",
        };
        self.save_meta_cache(name, &list);
    }

    /// What the lists and search ask for: this device's packages, gizlets with only
    /// development releases too, since each gizlet can follow the dev channel, hosted
    /// gizlets, and Schema 4/5 split asset packages (`split=2`).
    fn query(target: &str) -> String {
        format!("target={}&tier={}{}&hosted=1&split=2", encode(target), encode(&apps::device_tier()), Channel::Dev.query())
    }

    fn fetch_gizlet_list(&self, suffix: &str) -> Result<Vec<Summary>, Error> {
        Ok(self.catalog_page(suffix, None, CatalogSort::Default, false)?.gizlets)
    }

    pub fn cached_home(&self) -> Option<StoreHome> {
        self.load_meta_cache::<StoreHome>("home-v1.json").filter(|home| !home.hero.has_more())
    }

    pub fn save_home(&self, home: &StoreHome) {
        if !home.revalidated && !home.hero.has_more() {
            self.save_meta_cache("home-v1.json", home);
        }
    }

    /// One request for the first unfiltered Featured screen. Only an unsupported
    /// endpoint triggers legacy discovery. Offline and server failures keep the cache.
    pub fn store_home(&self) -> Result<Option<StoreHome>, Error> {
        #[derive(Deserialize)]
        struct Home {
            featured: WirePage,
            hero: WirePage,
            platform_awesome_counts: BTreeMap<String, usize>,
            compat: Option<String>,
        }
        let targets = apps::device_targets();
        let primary = targets.first().ok_or_else(|| Error::Other("this device has no target".into()))?;
        let mut url = format!("{}/v1/store/home?{}", self.api(), Self::query(primary));
        if let Some(second) = targets.get(1) {
            url.push_str(&format!("&compat={}", encode(second)));
        }
        let cached = self.cached_home();
        let mut headers = self.anonymous_device_headers(&url);
        if let Some(tag) = cached.as_ref().and_then(|h| h.etag.as_ref()) {
            headers.push(("if-none-match".into(), tag.clone()));
        }
        let (status, body, etag) = http_exchange_full(
            reqwest::Method::GET, &url, Some("application/json"), headers, None, JSON_LIMIT,
            Duration::from_secs(30), true,
        )?;
        if matches!(status, 404 | 405) {
            return Ok(None);
        }
        if status == 304 {
            let mut home = cached.filter(|h| h.etag.is_some())
                .ok_or_else(|| Error::Other("Store returned 304 without a cached home".into()))?;
            home.revalidated = true;
            return Ok(Some(home));
        }
        let bytes = json_status(status, body)?;
        let home: Home = serde_json::from_slice(&bytes).map_err(other)?;
        if home.compat.as_ref() != targets.get(1) {
            return Ok(None);
        }
        Ok(Some(StoreHome {
            etag,
            revalidated: false,
            featured: home.featured.into_page(),
            hero: home.hero.into_page(),
            counts: home.platform_awesome_counts,
        }))
    }

    /// Ask only for the platform picker counts, with the same eligibility as browsing.
    /// An older server returns all shelves and ignores `compat`. In that case only,
    /// keep the old per-platform maximum approximation across the two responses.
    pub fn platform_counts(&self) -> Result<BTreeMap<String, usize>, Error> {
        #[derive(Deserialize)]
        struct Counts {
            compat: Option<String>,
            platform_awesome_counts: BTreeMap<String, usize>,
        }
        let api = self.api();
        let targets = apps::device_targets();
        let fetch = |target: &str, compat: Option<&String>| -> Result<Counts, Error> {
            let mut url = format!("{api}/v1/featured?{}&view=counts", Self::query(target));
            if let Some(second) = compat {
                url.push_str(&format!("&compat={}", encode(second)));
            }
            serde_json::from_slice(&self.get_json(&url, JSON_LIMIT)?).map_err(other)
        };
        let primary = targets.first().ok_or_else(|| Error::Other("this device has no target".into()))?;
        let first = fetch(primary, targets.get(1))?;
        let mut counts = first.platform_awesome_counts;
        for target in targets.iter().skip(1).filter(|t| Some(*t) != first.compat.as_ref()) {
            if let Ok(extra) = fetch(target, None) {
                for (key, n) in extra.platform_awesome_counts {
                    let count = counts.entry(key).or_default();
                    *count = (*count).max(n);
                }
            }
        }
        Ok(counts)
    }

    /// Lists non-runtime gizlets matching `query` across compatible device targets.
    ///
    /// When `query.kind` is `"service"`, `category` and `platform` are omitted;
    /// `platform = "service"` is likewise never sent (pass `kind = "service"` instead).
    pub fn list_gizlets(&self, query: &CatalogQuery, cursors: Option<&[Option<String>]>) -> Result<CatalogPage, Error> {
        let is_service = query.kind.as_deref() == Some("service") || query.platform.as_deref() == Some("service");
        let mut params = String::new();
        if let Some(aw) = query.awesome {
            params.push_str(if aw { "&awesome=1" } else { "&awesome=0" });
        }
        if let Some(h) = query.hero {
            params.push_str(if h { "&hero=1" } else { "&hero=0" });
        }
        if is_service {
            params.push_str("&kind=service");
        } else if let Some(kind) = query.kind.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            params.push_str("&kind=");
            params.push_str(&encode(kind));
        }
        if !is_service {
            if let Some(cat) = query.category.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                params.push_str("&category=");
                params.push_str(&encode(cat));
            }
            if let Some(plat) = query.platform.as_deref().map(str::trim).filter(|s| !s.is_empty() && *s != "service") {
                params.push_str("&platform=");
                params.push_str(&encode(plat));
            }
        }
        for tag in &query.tags {
            let t = tag.trim();
            if !t.is_empty() {
                params.push_str("&tag=");
                params.push_str(&encode(t));
            }
        }
        if query.sort != CatalogSort::Default {
            params.push_str("&sort=");
            params.push_str(query.sort.as_str());
        }
        let limit = query.limit.clamp(1, 100);
        params.push_str(&format!("&limit={limit}"));
        self.catalog_page(&params, cursors, query.sort, query.hero == Some(true))
    }

    fn catalog_page(
        &self,
        params: &str,
        cursors: Option<&[Option<String>]>,
        sort: CatalogSort,
        require_all: bool,
    ) -> Result<CatalogPage, Error> {
        let api = self.api();
        let targets = apps::device_targets();
        // Two independent cursors from an old server must finish separately, even
        // after an upgrade. A shared keyset cursor can resume either target.
        let union = targets.len() == 2 && cursors.is_none_or(|prev| prev.len() == 1);
        let mut next_cursors = cursors.unwrap_or_default().to_vec();
        let fallback_cursor = if union { next_cursors.first().cloned().flatten() } else { None };
        next_cursors.resize(targets.len(), fallback_cursor);
        let mut indices = Vec::new();
        let mut urls = Vec::new();
        for (i, target) in targets.iter().enumerate() {
            let mut url = format!("{api}/v1/gizlets?{}{params}", Self::query(target));
            if cursors.is_some() {
                let Some(cursor) = next_cursors[i].as_deref().filter(|c| !c.is_empty()) else { continue };
                url.push_str(&format!("&cursor={}", encode(cursor)));
            }
            url.push_str("&view=launcher");
            indices.push(i);
            urls.push(url);
        }
        if urls.is_empty() {
            return Ok(CatalogPage { gizlets: Vec::new(), next_cursors });
        }
        let parse = |body: Vec<u8>| serde_json::from_slice::<WirePage>(&body).map_err(other);
        if targets.len() == 1 {
            return Ok(parse(self.get_json(&urls[0], JSON_LIMIT)?)?.into_page());
        }
        let responses: Vec<_> = if union {
            let url = format!("{}&compat={}", urls[0], encode(&targets[1]));
            let first = parse(self.get_json(&url, JSON_LIMIT)?)?;
            if first.compat.as_ref() == Some(&targets[1]) {
                return Ok(first.into_page());
            } else {
                // Legacy servers ignore the new parameters. Reuse the primary reply.
                vec![Ok(first), self.get_json(&urls[1], JSON_LIMIT).and_then(parse)]
            }
        } else {
            self.get_many_json(&urls, JSON_LIMIT).into_iter().map(|r| r.and_then(parse)).collect()
        };
        let mut found: Vec<Summary> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        let mut any_ok = false;
        let mut first_err: Option<Error> = None;
        for (target_idx, resp) in indices.into_iter().zip(responses) {
            match resp {
                Ok(page) => {
                    any_ok = true;
                    next_cursors[target_idx] = page.next_cursor.filter(|c| !c.is_empty());
                    for g in page.gizlets {
                        if !g.is_runtime() && seen.insert(g.repo.to_ascii_lowercase()) {
                            found.push(g);
                        }
                    }
                }
                Err(e) => {
                    // Hero is cached as one complete set across targets. Do not overwrite it
                    // with a partial result when a secondary target goes offline.
                    if require_all || (cursors.is_none() && target_idx == 0) {
                        return Err(e);
                    }
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
        }
        if !any_ok {
            return Err(first_err.unwrap_or_else(|| Error::Other("catalog request failed".into())));
        }
        // Only legacy, independently paginated targets need a client-side merge.
        sort_by_catalog_sort(&mut found, sort);
        Ok(CatalogPage { gizlets: found, next_cursors })
    }

    /// Lists all `listed` shared runtimes compatible with this device across [`apps::device_targets`],
    /// deduplicated by runtime `id` (primary target wins) and sorted by lowercase name.
    pub fn runtimes(&self, channel: Channel) -> Result<Vec<RuntimeCatalogEntry>, Error> {
        #[derive(Deserialize)]
        struct Answer {
            runtimes: Vec<RuntimeCatalogEntry>,
        }
        let api = self.api();
        let tier = encode(&apps::device_tier());
        let urls: Vec<String> = apps::device_targets()
            .iter()
            .map(|target| format!("{api}/v1/runtimes?target={}&tier={tier}{}", encode(target), channel.query()))
            .collect();
        let responses = self.get_many_json(&urls, JSON_LIMIT);
        let mut out: Vec<RuntimeCatalogEntry> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        for (i, resp) in responses.into_iter().enumerate() {
            match resp.and_then(|body| serde_json::from_slice::<Answer>(&body).map_err(other)) {
                Ok(ans) => {
                    for rt in ans.runtimes {
                        if seen.insert(rt.id.clone()) {
                            out.push(rt);
                        }
                    }
                }
                Err(e) if i == 0 => return Err(e),
                Err(_) => {}
            }
        }
        out.sort_by(|a, b| {
            a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()).then_with(|| a.repo.cmp(&b.repo))
        });
        Ok(out)
    }

    /// The Store's featured carousel: listed gizlets across compatible targets in `default`
    /// rank order, saved locally for offline boot.
    pub fn featured(&self) -> Result<Vec<Summary>, Error> {
        let items = self.fetch_gizlet_list("&limit=48")?;
        if let Ok(body) = serde_json::to_vec(&items) {
            let _ = write_atomic(&self.featured_list_path(), &body);
        }
        Ok(items)
    }

    /// The featured list last fetched, falling back on OTA upgrade to legacy caches:
    /// `awesome.json` (v0.12.2–v0.12.4) and then `featured.json` (pre-v0.12.2).
    pub fn featured_saved(&self) -> Option<Vec<Summary>> {
        if let Ok(bytes) = fs::read(self.featured_list_path()) {
            if let Ok(items) = serde_json::from_slice::<Vec<Summary>>(&bytes) {
                return Some(items);
            }
        }
        // Offline OTA migration fallback: devices upgrading from v0.12.2–v0.12.4 cached
        // `Vec<Summary>` in `awesome.json` before the manual `awesome` mark was removed.
        if let Ok(bytes) = fs::read(self.legacy_awesome_path()) {
            if let Ok(items) = serde_json::from_slice::<Vec<Summary>>(&bytes) {
                return Some(items);
            }
        }
        let legacy: Featured = serde_json::from_slice(&fs::read(self.legacy_featured_path()).ok()?).ok()?;
        Some(extract_legacy_featured(&legacy))
    }

    /// Listed apps and services this device can install that match `q` across all compatible targets.
    pub fn search(&self, q: &str) -> Result<Vec<Summary>, Error> {
        let encoded_q = encode(q.trim());
        self.fetch_gizlet_list(&format!("&limit=48&q={encoded_q}"))
    }

    /// Listed apps in `category` (`"game"` or `"app"`), optionally filtered by runtime
    /// `platform` (`"native"`, `"portmaster"`, `"nes"`, ...), fetched concurrently across
    /// all compatible targets and merged in cumulative Fame order.
    ///
    /// Pass `cursors = None` for the first page, or `Some(prev)` to fetch the next page
    /// only for targets that still have an active cursor.
    pub fn list_catalog(
        &self,
        category: &str,
        platform: Option<&str>,
        cursors: Option<&[Option<String>]>,
    ) -> Result<CatalogPage, Error> {
        self.list_catalog_kind("app", Some(category), platform, cursors)
    }

    /// Listed background services in server order across all compatible targets.
    pub fn list_services_catalog(&self, cursors: Option<&[Option<String>]>) -> Result<CatalogPage, Error> {
        self.list_catalog_kind("service", None, None, cursors)
    }

    fn list_catalog_kind(
        &self,
        kind: &str,
        category: Option<&str>,
        platform: Option<&str>,
        cursors: Option<&[Option<String>]>,
    ) -> Result<CatalogPage, Error> {
        let query = CatalogQuery {
            kind: Some(kind.into()),
            category: category.map(str::to_string),
            platform: platform.map(str::to_string),
            sort: CatalogSort::Default,
            limit: 48,
            ..CatalogQuery::default()
        };
        self.list_gizlets(&query, cursors)
    }

    /// The repository a link names: a short link (`rocket`, `gizlet.io/rocket`), any way of
    /// writing a GitHub repository, or a hosted gizlet's key or page (`gizlet.io/idy/rocket-snail`,
    /// also on a mirror's host).
    pub fn resolve(&self, link: &str) -> Result<String, Error> {
        #[derive(Deserialize)]
        struct Resolved {
            repo: String,
        }
        let link = link.trim();
        if link.is_empty() {
            return Err(Error::Other("enter a link".into()));
        }
        let short = !link.contains('/') && !link.contains('.');
        let url = if short { format!("gizlet.io/{}", link.to_ascii_lowercase()) } else { link.to_string() };
        let resolved: Resolved = serde_json::from_slice(&self.get_json(&format!("{}/v1/resolve?url={}", self.api(), encode(&url)), JSON_LIMIT)?).map_err(other)?;
        Ok(resolved.repo)
    }

    /// A gizlet's page, whatever its visibility but blocked.
    pub fn detail(&self, repo: &str) -> Result<Detail, Error> {
        serde_json::from_slice(&self.get_json(&format!("{}/v1/gizlets/{}", self.api(), repo_path(repo)?), JSON_LIMIT)?).map_err(other)
    }

    /// The package this device would install from `channel`: for its own target, else a static musl one.
    pub fn offer(&self, repo: &str, channel: Channel) -> Result<Offer, Error> {
        let repo = repo_path(repo)?;
        let api = self.api();
        let mut answer = Err(Error::Other("this device has no target".into()));
        for target in apps::device_targets() {
            let url = format!("{api}/v1/gizlets/{repo}/install?target={}&tier={}{}&split=2", encode(&target), encode(&apps::device_tier()), channel.query());
            answer = self.get_json(&url, JSON_LIMIT).and_then(|body| serde_json::from_slice(&body).map_err(other));
            if !matches!(&answer, Err(e) if e.code() == Some("no_compatible_package")) {
                break;
            }
        }
        answer
    }

    /// The package to install from `repo`, and the channel it is on: `channel` when named; else the
    /// one recorded for what is installed from it, else stable, or dev for a gizlet that has only
    /// development releases.
    pub fn offer_on(&self, repo: &str, channel: Option<Channel>) -> Result<(Offer, Channel), Error> {
        let recorded = self.origins().into_values().find(|o| o.repo.eq_ignore_ascii_case(repo)).map(|o| o.channel);
        if let Some(channel) = channel.or(recorded) {
            return Ok((self.offer(repo, channel)?, channel));
        }
        match self.offer(repo, Channel::Stable) {
            Err(e) if e.code() == Some("not_found") => {
                let dev_only = self.detail(repo).ok().is_some_and(|d| d.summary.dev_only());
                if !dev_only {
                    return Err(e);
                }
                Ok((self.offer(repo, Channel::Dev)?, Channel::Dev))
            }
            offer => Ok((offer?, Channel::Stable)),
        }
    }

    fn offer_on_with_library(&self, library: &Library, repo: &str, channel: Option<Channel>) -> Result<(Offer, Channel), Error> {
        let recorded = self
            .origins()
            .into_values()
            .chain(library.runtimes().into_iter().filter_map(|rt| self.runtime_origin(library, rt.id())))
            .find(|o| o.repo.eq_ignore_ascii_case(repo))
            .map(|o| o.channel);
        if let Some(channel) = channel.or(recorded) {
            return Ok((self.offer(repo, channel)?, channel));
        }
        self.offer_on(repo, None)
    }

    /// What installing the gizlet an app asked for installs: `link`, its key or a short link, from
    /// the development releases when the version the person confirmed is one, else from the channel
    /// an install chooses (see `offer_on`).
    pub fn offer_requested(&self, link: &str, version: &str, channel: Option<Channel>) -> Result<(Offer, Channel), Error> {
        let repo = if is_repo(link) { link.to_owned() } else { self.resolve(link)? };
        // The channel the request kept; requests left before it was kept say it by their version.
        let channel = channel.or((Channel::of(version) == Channel::Dev).then_some(Channel::Dev));
        self.offer_on(&repo, channel)
    }

    /// Installs or updates what `repo` holds, an app, service or runtime, from its channel (see `offer_on`).
    pub fn install(&self, library: &Library, repo: &str, channel: Option<Channel>, progress: &mut dyn FnMut(Progress)) -> Result<App, Error> {
        let (offer, channel) = self.offer_on_with_library(library, repo, channel)?;
        let kind = kind_of(&offer.kind)?;
        let source = Source {
            repo: &offer.repo,
            category: offer.category.as_deref(),
            platform: offer.platform.as_deref(),
            tags: offer.tags.as_deref(),
            repository_id: offer.repository_id,
            id: &offer.id,
            kind,
            replaces: None,
            version: &offer.version,
            tag: &offer.tag,
            channel,
            runtimes: &offer.runtimes,
        };
        self.install_package(library, source, &offer.package, progress)
    }

    /// Installs `repo` only while it offers what was asked for: `id`, as `kind`. A page shown from
    /// saved lists may be out of date, and a service is only installed after asking.
    pub fn install_expecting(&self, library: &Library, repo: &str, id: &str, kind: Kind, channel: Option<Channel>, progress: &mut dyn FnMut(Progress)) -> Result<App, Error> {
        let (offer, channel) = self.offer_on_with_library(library, repo, channel)?;
        let offered = kind_of(&offer.kind)?;
        if offer.id != id || offered != kind {
            return Err(Error::Other(format!("{repo} now offers {} as {}; open its page again", offer.id, apps::kind_word(offered))));
        }
        let source = Source {
            repo: &offer.repo,
            category: offer.category.as_deref(),
            platform: offer.platform.as_deref(),
            tags: offer.tags.as_deref(),
            repository_id: offer.repository_id,
            id: &offer.id,
            kind,
            replaces: None,
            version: &offer.version,
            tag: &offer.tag,
            channel,
            runtimes: &offer.runtimes,
        };
        self.install_package(library, source, &offer.package, progress)
    }

    /// Installs the update `/v1/updates` offered, an older stable release too after switching back to stable.
    pub fn upgrade(&self, library: &Library, update: &UpdateStatus, progress: &mut dyn FnMut(Progress)) -> Result<App, Error> {
        let (Some(package), Some(version), Some(tag)) = (&update.package, &update.version, &update.tag) else {
            return Err(Error::Other(format!("{} has no update", update.id)));
        };
        // An update keeps the kind: an app that became a service, or the reverse, is installed again by hand.
        let kind = library.get(&update.id).map_err(Error::Other)?.manifest.kind();
        if kind_of(update.kind.as_deref().unwrap_or("app"))? != kind {
            return Err(Error::Other(format!("{} is no longer {}; uninstall it and install it again", update.id, apps::kind_word(kind))));
        }
        let origin = self.origin_for_kind(library, &update.id, kind);
        // An update found for the channel it followed then: not once it follows another.
        let channel = origin.as_ref().map(|o| o.channel).unwrap_or_default();
        if update.channel.is_some_and(|asked| asked != channel) {
            return Err(Error::Other(format!("{} now follows the {channel} channel; check for updates again", update.id)));
        }
        // The repository it came from, by GitHub's id when the API knows it now and did not then.
        let repository_id = update.repository_id.or_else(|| origin.and_then(|o| o.repository_id));
        let source = Source {
            repo: &update.repo,
            category: update.category.as_deref(),
            platform: update.platform.as_deref(),
            tags: update.tags.as_deref(),
            repository_id,
            id: &update.id,
            kind,
            replaces: Some(&update.installed),
            version,
            tag,
            channel,
            runtimes: &update.runtimes,
        };
        self.install_package(library, source, package, progress)
    }

    /// Makes the Store follow `channel` for the installed gizlet `id`, from now on. It is
    /// installed from the Store; what is installed stays until an update replaces it.
    pub fn set_channel(&self, library: &Library, id: &str, channel: Channel) -> Result<Kind, Error> {
        let _lock = self.lock(library)?;
        let kind = library.get(id).map_err(Error::Other)?.manifest.kind();
        if kind == Kind::Runtime {
            let Some(mut origin) = self.runtime_origin(library, id) else {
                return Err(Error::OtherSource { id: id.into(), from: None });
            };
            if origin.channel != channel {
                origin.channel = channel;
                self.write_runtime_origin(library, id, Some(origin)).map_err(other)?;
            }
            return Ok(kind);
        }
        let mut origins = self.origins();
        let Some(origin) = origins.get_mut(id) else {
            return Err(Error::OtherSource { id: id.into(), from: None });
        };
        if origin.channel != channel {
            origin.channel = channel;
            self.write_origins(&origins).map_err(other)?;
        }
        Ok(kind)
    }

    fn install_package(&self, library: &Library, source: Source<'_>, package: &Package, progress: &mut dyn FnMut(Progress)) -> Result<App, Error> {
        let Source { repo, id, .. } = source;
        if !apps::is_valid_id(id) {
            return Err(Error::Other(format!("{id:?} is not an app ID")));
        }
        // One Store change at a time, across processes: downloads, installs and origins.
        let _lock = self.lock(library)?;
        let current = library.get(id).ok();
        let current_origin = self.origin_for_kind(library, id, source.kind);
        if let Some(expected) = source.replaces {
            // An update is for the copy its repository installed: not for one another install put in its
            // place since, from another repository or a file, even with the same version. Installing from
            // there is the user's choice; an update found before it must not undo it.
            let from_there = current_origin.as_ref().is_some_and(|o| {
                o.repo.eq_ignore_ascii_case(repo) && (o.repository_id.is_none() || source.repository_id.is_none() || o.repository_id == source.repository_id)
            });
            if !from_there || current.as_ref().is_none_or(|app| app.manifest.version != expected) {
                return Err(Error::Other(format!("{id} changed while waiting to update; check for updates again")));
            }
        }
        // An update found for the channel it followed then, which a channel switch since has changed:
        // checked again here, under the lock that switch takes too.
        let current_channel = current_origin.as_ref().map(|o| o.channel).unwrap_or_default();
        if source.replaces.is_some() && current_channel != source.channel {
            return Err(Error::Other(format!("{id} now follows the {current_channel} channel; check for updates again")));
        }
        check_kind(current.as_ref(), id, source.kind)?;
        let (Some(url), Some(sha256), Some(size)) = (&package.url, &package.sha256, package.size) else {
            return Err(Error::Other("the package is still being checked; try again in a minute".into()));
        };
        if !valid_package_metadata(sha256, size) {
            return Err(Error::Other("the Store sent an invalid package".into()));
        }

        struct ValidatedAsset {
            name: String,
            mount: String,
            sha256: String,
            size: u64,
            url: String,
        }
        let mounted_volumes = if package.assets.as_deref().is_some_and(|a| !a.is_empty()) {
            crate::local_assets::MountedVolumes::detect()
        } else {
            crate::local_assets::MountedVolumes::default()
        };
        let installed_hosted: std::collections::BTreeSet<String> = current
            .as_ref()
            .map(|app| library.installed_hosted_assets(app))
            .unwrap_or_default();
        let mut validated_assets: Vec<ValidatedAsset> = Vec::new();
        let mut local_bypass_assets: Vec<apps::AssetInput> = Vec::new();
        if let Some(raw_assets) = package.assets.as_deref().filter(|a| !a.is_empty()) {
            if source.kind == Kind::Runtime {
                return Err(Error::Other("runtime packages cannot declare assets".into()));
            }
            if raw_assets.len() > apps::MAX_ASSETS {
                return Err(Error::Other("the Store sent too many asset packs".into()));
            }
            let mut seen_names = HashSet::new();
            for asset in raw_assets {
                if !apps::is_valid_asset_name(&asset.name)
                    || !apps::is_valid_asset_mount(&asset.mount)
                    || (asset.kind == apps::AssetKind::File && asset.download)
                    || !seen_names.insert(asset.name.clone())
                {
                    return Err(Error::Other("the Store sent an invalid asset pack".into()));
                }
                // Local-only (`download = false`) slots are never downloaded from the Store.
                if !asset.download {
                    continue;
                }
                let (Some(a_url), Some(a_sha256), Some(a_size)) = (&asset.url, &asset.sha256, asset.size) else {
                    return Err(Error::Other("the package is still being checked; try again in a minute".into()));
                };
                if !valid_package_metadata(a_sha256, a_size) {
                    return Err(Error::Other("the Store sent an invalid asset pack".into()));
                }
                // Optional hosted DLCs: NEVER auto-download on fresh install; on update, keep/update ONLY if already installed!
                if !asset.required && !installed_hosted.contains(&asset.name) {
                    continue;
                }
                // Required hosted slot that is local-capable and already satisfied by a local TF2/disk hit (and not installed as hosted): 0 B local reuse!
                let local_capable = !asset.detect.is_empty()
                    || crate::local_assets::load_bindings(&self.prefix)
                        .apps
                        .get(id)
                        .is_some_and(|m| m.contains_key(&asset.name));
                if asset.required
                    && !installed_hosted.contains(&asset.name)
                    && crate::local_assets::has_ready_local_slot(
                        &self.prefix,
                        id,
                        &asset.name,
                        asset.kind,
                        local_capable,
                        &mounted_volumes,
                    )
                {
                    local_bypass_assets.push(apps::AssetInput {
                        name: asset.name.clone(),
                        mount: asset.mount.clone(),
                        size: a_size,
                        sha256: a_sha256.clone(),
                        source: apps::AssetSource::LocalBypass,
                    });
                    continue;
                }
                validated_assets.push(ValidatedAsset {
                    name: asset.name.clone(),
                    mount: asset.mount.clone(),
                    sha256: a_sha256.clone(),
                    size: a_size,
                    url: a_url.clone(),
                });
            }
        }

        // Install/upgrade missing or outdated runtimes FIRST, aborting before touching the app.
        let added_runtimes = self.install_runtime_deps(library, source.runtimes, source.channel, progress)?;

        // Check on-disk asset integrity BEFORE downloading so unchanged `.gzla` packs transfer 0 B.
        // Same-ID replacement can reuse verified assets regardless of which repo installed them.
        let mut download_asset_indices: Vec<usize> = Vec::new();
        for (i, asset) in validated_assets.iter().enumerate() {
            let origin_ok = current_origin
                .as_ref()
                .is_none_or(|o| origin_has_asset(o, &asset.name, &asset.mount, asset.size, &asset.sha256));
            let reusable = origin_ok
                && library.can_reuse_asset(id, source.kind, &asset.name, &asset.mount, asset.size, &asset.sha256);
            if !reusable {
                download_asset_indices.push(i);
            }
        }

        let mut keep_hashes: Vec<String> = Vec::with_capacity(1 + download_asset_indices.len());
        keep_hashes.push(sha256.clone());
        let mut total_download_bytes = size;
        for &idx in &download_asset_indices {
            keep_hashes.push(validated_assets[idx].sha256.clone());
            total_download_bytes = total_download_bytes.saturating_add(validated_assets[idx].size);
        }

        let mut downloaded_assets: BTreeMap<String, PathBuf> = BTreeMap::new();
        let mut completed_bytes = 0u64;
        let code_file = match self.download_file(
            &self.asset_url(url),
            sha256,
            size,
            "gzl",
            &keep_hashes,
            completed_bytes,
            total_download_bytes,
            progress,
        ) {
            Ok(file) => file,
            Err(error) => {
                for added_id in added_runtimes {
                    let _ = library.remove(&added_id);
                }
                return Err(error);
            }
        };
        completed_bytes = completed_bytes.saturating_add(size);

        for &idx in &download_asset_indices {
            let asset = &validated_assets[idx];
            match self.download_file(
                &self.asset_url(&asset.url),
                &asset.sha256,
                asset.size,
                "gzla",
                &keep_hashes,
                completed_bytes,
                total_download_bytes,
                progress,
            ) {
                Ok(path) => {
                    downloaded_assets.insert(asset.name.clone(), path);
                    completed_bytes = completed_bytes.saturating_add(asset.size);
                }
                Err(error) => {
                    if matches!(error, Error::Cancelled) {
                        let _ = fs::remove_file(&code_file);
                        for path in downloaded_assets.values() {
                            let _ = fs::remove_file(path);
                        }
                    }
                    for added_id in added_runtimes {
                        let _ = library.remove(&added_id);
                    }
                    return Err(error);
                }
            }
        }

        if let Some(control) = &self.control {
            if let Err(error) = control.begin_install() {
                let _ = fs::remove_file(&code_file);
                for path in downloaded_assets.values() {
                    let _ = fs::remove_file(path);
                }
                for added_id in added_runtimes {
                    let _ = library.remove(&added_id);
                }
                return Err(error);
            }
        }
        progress(Progress::Installing);
        // What a newer launcher recorded about it stays, for that launcher.
        let previous = current_origin.filter(|o| o.repo.eq_ignore_ascii_case(repo));
        let platform = source
            .platform
            .map(str::to_owned)
            .or_else(|| previous.as_ref().and_then(|o| o.platform.clone()));
        let tags = match source.tags {
            Some(tags) => Some(tags.to_vec()),
            None => previous.as_ref().and_then(|o| o.tags.clone()),
        };
        let origin_assets = (!validated_assets.is_empty()).then(|| {
            validated_assets
                .iter()
                .map(|a| OriginAsset {
                    name: a.name.clone(),
                    mount: a.mount.clone(),
                    sha256: a.sha256.clone(),
                    size: a.size,
                })
                .collect()
        });
        let origin = Origin {
            repo: repo.into(),
            category: source.category.map(str::to_owned),
            platform,
            tags,
            repository_id: source.repository_id,
            version: source.version.into(),
            tag: source.tag.into(),
            sha256: sha256.clone(),
            channel: source.channel,
            assets: origin_assets,
            other: previous.map(|o| o.other).unwrap_or_default(),
        };

        let mut remaining_fallbacks = validated_assets.len();
        let installed: Result<App, Error> = loop {
            let mut asset_inputs: Vec<apps::AssetInput> = validated_assets
                .iter()
                .map(|a| apps::AssetInput {
                    name: a.name.clone(),
                    mount: a.mount.clone(),
                    size: a.size,
                    sha256: a.sha256.clone(),
                    source: match downloaded_assets.get(&a.name) {
                        Some(path) => apps::AssetSource::File(path.clone()),
                        None => apps::AssetSource::Reuse,
                    },
                })
                .collect();
            asset_inputs.extend(local_bypass_assets.iter().cloned());

            let attempt = self.install_recorded_result(
                library,
                id,
                source.kind,
                Some(origin.clone()),
                || library.install_as_with_assets(&code_file, id, source.kind, &asset_inputs),
                |store_err| apps::InstallError::Message(store_err.to_string()),
            );
            match attempt {
                Ok(app) => break Ok(app),
                Err(apps::InstallError::ReuseInvalid { name, .. }) if remaining_fallbacks > 0 => {
                    remaining_fallbacks -= 1;
                    let Some(spec) = validated_assets.iter().find(|a| a.name == name) else {
                        break Err(Error::Other(format!("unknown asset {name}")));
                    };
                    if !keep_hashes.contains(&spec.sha256) {
                        keep_hashes.push(spec.sha256.clone());
                    }
                    match self.download_file(
                        &self.asset_url(&spec.url),
                        &spec.sha256,
                        spec.size,
                        "gzla",
                        &keep_hashes,
                        0,
                        spec.size,
                        progress,
                    ) {
                        Ok(path) => {
                            downloaded_assets.insert(spec.name.clone(), path);
                            progress(Progress::Installing);
                            continue;
                        }
                        Err(err) => break Err(err),
                    }
                }
                Err(err) => break Err(Error::Other(err.to_string())),
            }
        };

        if !matches!(&installed, Err(Error::Offline)) {
            let _ = fs::remove_file(&code_file);
            for path in downloaded_assets.values() {
                let _ = fs::remove_file(path);
            }
        }
        if installed.is_err() {
            for added_id in added_runtimes {
                let _ = library.remove(&added_id);
            }
        } else if let Ok(app) = &installed {
            // Immediate post-install L1 -> L3 cache binding (zero disk traversal).
            // Ensure mounted volumes are detected even when the Store Offer omitted local-only slots.
            let mounted = if mounted_volumes.volumes.is_empty()
                && app.manifest.schema() >= 5
                && app.manifest.assets.iter().any(|a| a.is_local_capable())
            {
                crate::local_assets::MountedVolumes::detect()
            } else {
                mounted_volumes
            };
            let _ = crate::local_assets::bind_installed_app_from_cache(
                &self.prefix,
                &app.manifest,
                &mounted,
            );
        }
        installed
    }

    /// Downloads and installs a single hosted (`download = true`) `.gzla` DLC pack for an
    /// already-installed Store app or service, without reinstalling the base package.
    /// Returns [`Error::UpdateGameRequired`] if the installed base package is outdated and the
    /// Store no longer serves the matching `.gzla` pack.
    pub fn install_asset(
        &self,
        library: &Library,
        id: &str,
        slot_name: &str,
        progress: &mut dyn FnMut(Progress),
    ) -> Result<apps::ManifestAsset, Error> {
        let _lock = self.lock(library)?;
        let app = library.get(id).map_err(Error::Other)?;
        let kind = app.manifest.kind();
        if kind == Kind::Runtime {
            return Err(Error::Other(format!("{id} is a runtime, which does not support asset packs")));
        }
        if app.manifest.schema() < 4 {
            return Err(Error::Other(format!("{id} does not declare asset slots")));
        }
        let declared = app
            .manifest
            .assets
            .iter()
            .find(|a| a.name == slot_name)
            .cloned()
            .ok_or_else(|| Error::Other(format!("{id} has no asset slot {slot_name:?}")))?;
        if !declared.download {
            return Err(Error::Other(format!("asset slot {slot_name:?} is local-only (download = false)")));
        }
        let (Some(size), Some(sha256)) = (declared.size, declared.sha256.as_deref()) else {
            return Err(Error::Other(format!("asset slot {slot_name:?} is missing size or sha256")));
        };
        let origin = self
            .origin_for_kind(library, id, kind)
            .ok_or_else(|| Error::OtherSource { id: id.into(), from: None })?;
        let offer = self.offer(&origin.repo, origin.channel)?;
        let spec = offer
            .package
            .assets
            .as_deref()
            .and_then(|list| list.iter().find(|a| a.name == slot_name && a.download));
        let Some(spec) = spec else {
            return Err(Error::UpdateGameRequired { id: id.into(), asset: slot_name.into() });
        };
        if spec.mount != declared.mount
            || spec.size != Some(size)
            || spec.sha256.as_deref() != Some(sha256)
        {
            return Err(Error::UpdateGameRequired { id: id.into(), asset: slot_name.into() });
        }
        let Some(url) = spec.url.as_deref() else {
            return Err(Error::Other("the asset pack is still being checked; try again in a minute".into()));
        };
        let keep = [sha256.to_string()];
        let gzla_path = match self.download_file(
            &self.asset_url(url),
            sha256,
            size,
            "gzla",
            &keep,
            0,
            size,
            progress,
        ) {
            Ok(p) => p,
            // HTTP 404/410 from curl -f returns exit code 22 (pack GC'd after a newer release).
            Err(Error::Other(ref msg)) if msg.contains("curl 22") => {
                return Err(Error::UpdateGameRequired { id: id.into(), asset: slot_name.into() });
            }
            Err(err) => return Err(err),
        };
        progress(Progress::Installing);
        let install_res = library.install_asset_pack(id, slot_name, &gzla_path).map_err(Error::Other);
        let _ = fs::remove_file(&gzla_path);
        let installed_slot = install_res?;
        self.record_origin_asset_change(library, id, kind, Some(&installed_slot))?;
        crate::local_assets::clear_local_binding_for_hosted(library, id, slot_name);
        crate::inbox::describe_device(&self.prefix);
        Ok(installed_slot)
    }

    /// Installs a single local `.gzla` DLC pack into an installed app (used by Inbox v3 `asset_add`).
    pub fn install_local_asset(
        &self,
        library: &Library,
        id: &str,
        slot_name: &str,
        gzla_path: &Path,
    ) -> Result<apps::ManifestAsset, Error> {
        let _lock = self.lock(library)?;
        let app = library.get(id).map_err(Error::Other)?;
        let kind = app.manifest.kind();
        let installed_slot = library.install_asset_pack(id, slot_name, gzla_path).map_err(Error::Other)?;
        self.record_origin_asset_change(library, id, kind, Some(&installed_slot))?;
        crate::local_assets::clear_local_binding_for_hosted(library, id, slot_name);
        crate::inbox::describe_device(&self.prefix);
        Ok(installed_slot)
    }

    /// Removes an installed optional hosted DLC pack (`required = false`, `download = true`),
    /// preserving the base app, other slots, and all profile saves.
    pub fn remove_asset(
        &self,
        library: &Library,
        id: &str,
        slot_name: &str,
    ) -> Result<apps::ManifestAsset, Error> {
        let _lock = self.lock(library)?;
        let app = library.get(id).map_err(Error::Other)?;
        let kind = app.manifest.kind();
        let removed_slot = library.remove_asset_pack(id, slot_name).map_err(Error::Other)?;
        self.record_origin_asset_removal(library, id, kind, slot_name)?;
        crate::inbox::describe_device(&self.prefix);
        Ok(removed_slot)
    }

    fn record_origin_asset_change(
        &self,
        library: &Library,
        id: &str,
        kind: Kind,
        added: Option<&apps::ManifestAsset>,
    ) -> Result<(), Error> {
        if kind == Kind::Runtime {
            return Ok(());
        }
        let mut origins = self.origins();
        let Some(origin) = origins.get_mut(id) else {
            return Ok(());
        };
        if let Some(slot) = added {
            if let (Some(size), Some(sha256)) = (slot.size, slot.sha256.as_ref()) {
                let list = origin.assets.get_or_insert_with(Vec::new);
                list.retain(|a| a.name != slot.name);
                list.push(OriginAsset {
                    name: slot.name.clone(),
                    mount: slot.mount.clone(),
                    sha256: sha256.clone(),
                    size,
                });
                self.write_origins(&origins).map_err(other)?;
            }
        }
        let _ = library;
        Ok(())
    }

    fn record_origin_asset_removal(
        &self,
        library: &Library,
        id: &str,
        kind: Kind,
        slot_name: &str,
    ) -> Result<(), Error> {
        if kind == Kind::Runtime {
            return Ok(());
        }
        let mut origins = self.origins();
        let Some(origin) = origins.get_mut(id) else {
            return Ok(());
        };
        if let Some(list) = origin.assets.as_mut() {
            list.retain(|a| a.name != slot_name);
            if list.is_empty() {
                origin.assets = None;
            }
            self.write_origins(&origins).map_err(other)?;
        }
        let _ = library;
        Ok(())
    }

    /// Downloads, verifies (`sha256`, zip/CHECKSUMS/manifest/rootfs), and atomically installs
    /// missing or outdated runtime dependencies under the Store lock before installing a dependent.
    /// Returns the IDs of newly added runtimes (for rollback if the main package fails).
    fn install_runtime_deps(
        &self,
        library: &Library,
        runtimes: &[RuntimePackage],
        default_channel: Channel,
        progress: &mut dyn FnMut(Progress),
    ) -> Result<Vec<String>, Error> {
        if runtimes.is_empty() {
            return Ok(Vec::new());
        }
        struct StagedRuntime<'a> {
            rt: &'a RuntimePackage,
            channel: Channel,
            sha256: String,
            gzl_path: PathBuf,
            existed: bool,
        }
        struct CleanDir<'a>(&'a Path);
        impl Drop for CleanDir<'_> {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(self.0);
            }
        }

        let mut needed: Vec<(&RuntimePackage, String, String, u64, Channel, bool)> = Vec::new();
        let mut seen = HashSet::new();
        for rt in runtimes {
            if !seen.insert(rt.id.clone()) {
                continue;
            }
            if !apps::is_valid_id(&rt.id) {
                return Err(Error::Other(format!("{:?} is not a runtime ID", rt.id)));
            }
            repo_path(&rt.repo)?;
            check_kind(library.get(&rt.id).ok().as_ref(), &rt.id, Kind::Runtime)?;
            let (Some(url), Some(sha256), Some(size)) = (&rt.url, &rt.sha256, rt.size) else {
                return Err(Error::Other(format!("runtime {} is missing download metadata", rt.id)));
            };
            let sha256 = sha256.to_ascii_lowercase();
            if !valid_package_metadata(&sha256, size) {
                return Err(Error::Other(format!("the Store sent an invalid runtime package for {}", rt.id)));
            }
            let current = library.find_runtime(&rt.id).ok();
            let current_origin = self.runtime_origin(library, &rt.id);
            let current_matches = current.as_ref().is_some_and(|installed| {
                installed.manifest.version == rt.version
                    && current_origin.as_ref().is_some_and(|o| o.repo.eq_ignore_ascii_case(&rt.repo) && o.sha256 == sha256)
            });
            if current_matches {
                continue;
            }
            if crate::layout::is_runtime_mounted(&rt.id) {
                return Err(Error::Other(format!("runtime {} is mounted; quit apps using it first", rt.id)));
            }
            let channel = rt.channel.or_else(|| current_origin.map(|o| o.channel)).unwrap_or(default_channel);
            needed.push((rt, url.clone(), sha256, size, channel, current.is_some()));
        }

        if needed.is_empty() {
            return Ok(Vec::new());
        }

        self.clean_stale_tx_dirs();
        let tx_dir = self.downloads_dir().join(format!("tx-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tx_dir);
        fs::create_dir_all(&tx_dir).map_err(other)?;
        let _clean_tx = CleanDir(&tx_dir);

        // Phase 1: Download & verify ALL needed runtimes before swapping any on disk.
        let mut verified = Vec::with_capacity(needed.len());
        for (rt, url, sha256, size, channel, existed) in needed {
            let dl = self.download(&self.asset_url(&url), &sha256, size, progress)?;
            let gzl_path = tx_dir.join(format!("{}.gzl", rt.id));
            if fs::rename(&dl, &gzl_path).is_err() {
                fs::copy(&dl, &gzl_path).map_err(other)?;
                let _ = fs::remove_file(&dl);
            }
            library.verify_package(&gzl_path, &rt.id, Kind::Runtime).map_err(Error::Other)?;
            verified.push(StagedRuntime { rt, channel, sha256, gzl_path, existed });
        }

        // Phase 2: Commit each verified runtime + origin.json cleanly, rolling back new ones on error.
        let mut newly_added = Vec::new();
        for staged in verified {
            let rt = staged.rt;
            let previous = self.runtime_origin(library, &rt.id).filter(|o| o.repo.eq_ignore_ascii_case(&rt.repo));
            let tag = if rt.tag.is_empty() { format!("v{}", rt.version) } else { rt.tag.clone() };
            let origin = Origin {
                repo: rt.repo.clone(),
                category: None,
                platform: None,
                tags: None,
                repository_id: rt.repository_id.or_else(|| previous.as_ref().and_then(|o| o.repository_id)),
                version: rt.version.clone(),
                tag,
                sha256: staged.sha256,
                channel: staged.channel,
                assets: None,
                other: previous.map(|o| o.other).unwrap_or_default(),
            };
            let res = self.install_recorded(library, &rt.id, Kind::Runtime, Some(origin), || {
                library.install_as(&staged.gzl_path, &rt.id, Kind::Runtime).map_err(Error::Other)
            });
            match res {
                Ok(_) => {
                    if !staged.existed {
                        newly_added.push(rt.id.clone());
                    }
                }
                Err(error) => {
                    for added_id in newly_added {
                        let _ = library.remove(&added_id);
                    }
                    return Err(error);
                }
            }
        }
        Ok(newly_added)
    }

    /// Resolves and installs any missing `runner` / `runtimes` dependencies declared in `manifest`
    /// under the Store lock (matching already-installed runtimes on either channel first, otherwise
    /// querying the Store using `preferred_channel` or default Store offer resolution).
    fn ensure_local_runtimes(&self, library: &Library, manifest: &apps::Manifest, preferred_channel: Option<Channel>) -> Result<Vec<String>, Error> {
        let mut queue: std::collections::VecDeque<String> = manifest.runner.iter().chain(&manifest.runtimes).cloned().collect();
        if queue.is_empty() {
            return Ok(Vec::new());
        }
        let mut seen = HashSet::new();
        let mut added: Vec<String> = Vec::new();
        while let Some(spec) = queue.pop_front() {
            if !seen.insert(spec.clone()) {
                continue;
            }
            if let Ok(existing) = library.resolve_runtime(&spec) {
                for transitive in existing.manifest.runner.iter().chain(&existing.manifest.runtimes) {
                    if !seen.contains(transitive) {
                        queue.push_back(transitive.clone());
                    }
                }
                continue;
            }
            if !is_repo(&spec) {
                for rollback in added {
                    let _ = library.remove(&rollback);
                }
                return Err(Error::Other(format!("missing runtime dependency {spec}")));
            }
            let fetched = match preferred_channel {
                Some(channel) => self.offer(&spec, channel).map(|offer| (offer, channel)),
                None => self.offer_on_with_library(library, &spec, None),
            };
            let (offer, channel) = match fetched {
                Ok(found) => found,
                Err(error) => {
                    for rollback in added {
                        let _ = library.remove(&rollback);
                    }
                    return Err(error);
                }
            };
            if kind_of(&offer.kind)? != Kind::Runtime {
                for rollback in added {
                    let _ = library.remove(&rollback);
                }
                return Err(Error::Other(format!("{spec} is packaged as {}, not a runtime", offer.kind)));
            }
            let rt_pkg = RuntimePackage {
                repo: offer.repo.clone(),
                repository_id: offer.repository_id,
                id: offer.id.clone(),
                version: offer.version.clone(),
                tag: offer.tag.clone(),
                url: offer.package.url.clone(),
                sha256: offer.package.sha256.clone(),
                size: offer.package.size,
                channel: Some(channel),
            };
            let mut deps = offer.runtimes.clone();
            deps.push(rt_pkg);
            match self.install_runtime_deps(library, &deps, channel, &mut |_| {}) {
                Ok(new_ids) => added.extend(new_ids),
                Err(error) => {
                    for rollback in added {
                        let _ = library.remove(&rollback);
                    }
                    return Err(error);
                }
            }
        }
        Ok(added)
    }

    /// Installs `file`, a package already on the device that must hold `id` as `kind`. With
    /// `source` it is that repository's Store package, and its origin is recorded, so the Store
    /// updates it later. Without, it installs as a file, as [`Store::install_file`] does. Either
    /// replaces what is installed with the ID, wherever that came from.
    pub fn install_local(&self, library: &Library, file: &Path, id: &str, kind: Kind, source: Option<LocalSource<'_>>) -> Result<App, Error> {
        self.install_local_with_assets(library, file, id, kind, source, &[])
    }

    /// Installs `file` together with its Schema 4 `.gzla` asset inputs (`AssetSource::File` or `Reuse`).
    pub fn install_local_with_assets(
        &self,
        library: &Library,
        file: &Path,
        id: &str,
        kind: Kind,
        source: Option<LocalSource<'_>>,
        assets: &[apps::AssetInput],
    ) -> Result<App, Error> {
        self.install_local_with_assets_progress(library, file, id, kind, source, assets, &mut |_| {})
    }

    /// Installs `file` together with its Schema 4 `.gzla` asset inputs, reporting unpack/install progress.
    #[allow(clippy::too_many_arguments)]
    pub fn install_local_with_assets_progress(
        &self,
        library: &Library,
        file: &Path,
        id: &str,
        kind: Kind,
        source: Option<LocalSource<'_>>,
        assets: &[apps::AssetInput],
        progress: &mut dyn FnMut(apps::UnpackStage),
    ) -> Result<App, Error> {
        if !apps::is_valid_id(id) {
            return Err(Error::Other(format!("{id:?} is not an app ID")));
        }
        let _lock = self.lock(library)?;
        let manifest = apps::package_manifest(file).map_err(Error::Other)?;
        if manifest.id != id {
            return Err(Error::Other(format!("the package holds {}, not {id}", manifest.id)));
        }
        check_kind(library.get(id).ok().as_ref(), id, kind)?;
        let current_origin = self.origin_for_kind(library, id, kind);
        for input in assets {
            if matches!(input.source, apps::AssetSource::Reuse) {
                if let Some(origin) = &current_origin {
                    if !origin_has_asset(origin, &input.name, &input.mount, input.size, &input.sha256) {
                        return Err(Error::Other(format!(
                            "asset {} cannot be reused (installed origin does not match); full .gzla pack is required",
                            input.name
                        )));
                    }
                }
            }
        }
        let installed_names: std::collections::BTreeSet<String> = assets
            .iter()
            .filter(|a| !matches!(a.source, apps::AssetSource::LocalBypass))
            .map(|a| a.name.clone())
            .collect();
        let manifest_assets = manifest_origin_assets(&manifest, Some(&installed_names));
        let origin = match source {
            None => None,
            Some(source) => {
                repo_path(source.repo)?;
                if !is_sha256(source.sha256) {
                    return Err(Error::Other("the package's SHA-256 is invalid".into()));
                }
                // What the Store and a newer launcher recorded about it stays, as long as the repository does.
                let previous = current_origin.filter(|o| o.repo.eq_ignore_ascii_case(source.repo));
                Some(Origin {
                    repo: source.repo.into(),
                    category: previous.as_ref().and_then(|o| o.category.clone()),
                    platform: previous.as_ref().and_then(|o| o.platform.clone()),
                    tags: previous.as_ref().and_then(|o| o.tags.clone()),
                    repository_id: Some(source.repository_id),
                    version: source.version.into(),
                    tag: format!("v{}", source.version),
                    sha256: source.sha256.into(),
                    channel: source.channel,
                    assets: manifest_assets,
                    other: previous.map(|o| o.other).unwrap_or_default(),
                })
            }
        };
        let added = self.ensure_local_runtimes(library, &manifest, source.map(|s| s.channel))?;
        let res = self.install_recorded(library, id, kind, origin, || {
            library
                .install_as_with_assets_progress(file, id, kind, assets, progress)
                .map_err(|e| Error::Other(e.to_string()))
        });
        if res.is_err() {
            for added_id in added {
                let _ = library.remove(&added_id);
            }
        } else if let Ok(app) = &res {
            let _ = crate::local_assets::bind_installed_app_from_cache(
                &self.prefix,
                &app.manifest,
                &crate::local_assets::MountedVolumes::detect(),
            );
        }
        res
    }

    /// Downloads a single `.gzl` package into `store/downloads`, resuming a partial file
    /// of the same bytes, and checks its size and sha256.
    fn download(&self, url: &str, sha256: &str, size: u64, progress: &mut dyn FnMut(Progress)) -> Result<PathBuf, Error> {
        let keep = [sha256.to_string()];
        self.download_file(url, sha256, size, "gzl", &keep, 0, size, progress)
    }

    /// Downloads one file (`.gzl` or `.gzla`) into `store/downloads`, preserving active sibling
    /// files in `keep_hashes`, resuming `.part` files, reusing already-verified files, and
    /// reporting combined progress `(base_done + file_done, total_bytes)`.
    #[allow(clippy::too_many_arguments)]
    fn download_file(
        &self,
        url: &str,
        sha256: &str,
        size: u64,
        ext: &str,
        keep_hashes: &[String],
        base_done: u64,
        total_bytes: u64,
        progress: &mut dyn FnMut(Progress),
    ) -> Result<PathBuf, Error> {
        let dir = self.downloads_dir();
        fs::create_dir_all(&dir).map_err(other)?;
        // Purge unrelated leftovers while preserving siblings in this install transaction.
        for e in fs::read_dir(&dir).into_iter().flatten().flatten() {
            if e.file_type().is_ok_and(|t| t.is_file()) {
                let name = e.file_name();
                let name = name.to_string_lossy();
                if !keep_hashes.iter().any(|h| name.starts_with(h.as_str())) {
                    let _ = fs::remove_file(e.path());
                }
            }
        }
        let part = dir.join(format!("{sha256}.part"));
        let done = dir.join(format!("{sha256}.{ext}"));
        if fs::metadata(&done).is_ok_and(|m| m.is_file() && m.len() == size)
            && sha256_file(&done).is_ok_and(|sum| sum == sha256)
        {
            let _ = fs::remove_file(&part);
            progress(Progress::Downloading(base_done.saturating_add(size).min(total_bytes), total_bytes));
            return Ok(done);
        }
        let _ = fs::remove_file(&done);
        if fs::metadata(&part).is_ok_and(|m| m.len() > size) {
            let _ = fs::remove_file(&part);
        }
        let official = self.official();
        // Set once the site sent the download elsewhere: it goes on there without the device's credentials.
        let mut anonymous = false;
        let mut tries = 0;
        loop {
            if self.cancelled() {
                let _ = fs::remove_file(&part);
                return Err(Error::Cancelled);
            }
            let have = fs::metadata(&part).map_or(0, |m| m.len());
            if have == size {
                break;
            }
            if have > size || tries >= 5 {
                let _ = fs::remove_file(&part);
                return Err(Error::Other("the download did not match its size; try again".into()));
            }
            tries += 1;
            let mut curl = curl(url);
            let credentials = !anonymous && self.identify(&mut curl, url, &official);
            curl.args(["-f", "--max-time", "3600", "--speed-limit", "1024", "--speed-time", "30", "--max-filesize", &size.to_string(), "-o"]).arg(&part);
            if have > 0 {
                curl.args(["-C", "-"]);
            }
            curl.arg("--").arg(url);
            let mut child = curl.stdout(Stdio::null()).stderr(Stdio::piped()).spawn().map_err(|e| Error::Other(format!("cannot run curl: {e}")))?;
            loop {
                if self.cancelled() {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = fs::remove_file(&part);
                    return Err(Error::Cancelled);
                }
                let file_have = fs::metadata(&part).map_or(0, |m| m.len()).min(size);
                progress(Progress::Downloading(base_done.saturating_add(file_have).min(total_bytes), total_bytes));
                if child.try_wait().map_err(other)?.is_some() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(150));
            }
            let output = child.wait_with_output().map_err(other)?;
            if output.status.success() {
                continue;
            }
            let code = output.status.code().unwrap_or(-1);
            // curl's "too many redirects": a redirect, which credentials never follow.
            if code == 47 && credentials {
                anonymous = true;
                tries -= 1;
                continue;
            }
            eprintln!("gizlet store: {}", String::from_utf8_lossy(&output.stderr).trim());
            // Some bytes arrived: try again from where it stopped, a few times.
            let grew = fs::metadata(&part).map_or(0, |m| m.len()) > have;
            if tries >= 5 || !grew {
                return Err(if offline(code) { Error::Offline } else { Error::Other(format!("download failed (curl {code})")) });
            }
        }
        progress(Progress::Downloading(base_done.saturating_add(size).min(total_bytes), total_bytes));
        if sha256_file(&part).map_err(other)? != sha256 {
            let _ = fs::remove_file(&part);
            return Err(Error::Other("the download is damaged (sha256 mismatch); try again".into()));
        }
        fs::rename(&part, &done).map_err(other)?;
        Ok(done)
    }

    /// Holds the Store's lock, `<prefix>/store/.lock`, until dropped, and
    /// finishes a Store install that was cut short: every change to what is
    /// installed and where it came from happens under it, `gizlet install` and
    /// `gizlet uninstall` included.
    fn lock(&self, library: &Library) -> Result<File, Error> {
        fs::create_dir_all(&self.dir).map_err(other)?;
        let file = File::options().create(true).truncate(false).write(true).open(self.dir.join(".lock")).map_err(other)?;
        if self.control.is_some() {
            loop {
                if self.cancelled() {
                    return Err(Error::Cancelled);
                }
                match file.try_lock() {
                    Ok(()) => break,
                    Err(fs::TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(150)),
                    Err(fs::TryLockError::Error(error)) => return Err(other(error)),
                }
            }
        } else {
            file.lock().map_err(other)?;
        }
        self.recover(library)?;
        self.clean_stale_tx_dirs();
        Ok(file)
    }

    fn clean_stale_tx_dirs(&self) {
        let active = self.downloads_dir();
        let legacy = self.dir.join("downloads");
        for dir in [active.as_path(), legacy.as_path()] {
            for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
                if entry.file_type().is_ok_and(|t| t.is_dir())
                    && entry.file_name().to_string_lossy().starts_with("tx-")
                {
                    let _ = fs::remove_dir_all(entry.path());
                }
            }
        }
    }

    /// Finishes a Store install cut short (`Store::recover`), waiting for the Store's lock;
    /// nothing to do on a device whose Store folder does not exist.
    pub fn settle(&self, library: &Library) -> Result<(), Error> {
        if self.dir.is_dir() {
            drop(self.lock(library)?);
        }
        Ok(())
    }

    fn pending_path(&self) -> PathBuf {
        self.dir.join("pending.json")
    }

    /// An install recorded in `pending.json` before its package was committed
    /// ended without recording its origin: it is recorded if that version is
    /// installed now, and dropped otherwise.
    /// Until that succeeds, no other Store change is made.
    fn recover(&self, library: &Library) -> Result<(), Error> {
        let path = self.pending_path();
        let Some(pending) = fs::read(&path).ok().and_then(|b| serde_json::from_slice::<Pending>(&b).ok()) else {
            let _ = fs::remove_file(&path);
            return Ok(());
        };
        let landed = install_stamp(library, &pending.id).is_some_and(|now| Some(now) != pending.before);
        if landed {
            if pending.runtime || library.find_runtime(&pending.id).is_ok() {
                self.write_runtime_origin(library, &pending.id, pending.origin)
                    .map_err(|e| Error::Other(format!("cannot finish recording where {} came from: {e}", pending.id)))?;
            } else {
                let repo = pending.origin.as_ref().map(|o| o.repo.clone()).unwrap_or_default();
                self.set_origin(&pending.id, pending.origin)
                    .map_err(|e| Error::Other(format!("cannot finish recording where {} came from: {e}", pending.id)))?;
                if let Ok(app) = library.get(&pending.id) {
                    let _ = crate::local_assets::upsert_installed_rules_for_package(library, &app.manifest, &repo);
                }
            }
        }
        fs::remove_file(&path).map_err(|e| Error::Other(format!("{}: {e}", path.display())))
    }

    /// Runs `install`, changing `id`'s origin record to `origin` once it has
    /// committed, recoverably: see [`Store::recover`]. Holds the Store lock.
    fn install_recorded(&self, library: &Library, id: &str, kind: Kind, origin: Option<Origin>, install: impl FnOnce() -> Result<App, Error>) -> Result<App, Error> {
        self.install_recorded_result(library, id, kind, origin, install, |e| e)
    }

    fn install_recorded_result<E>(
        &self,
        library: &Library,
        id: &str,
        kind: Kind,
        origin: Option<Origin>,
        install: impl FnOnce() -> Result<App, E>,
        map_err: impl FnOnce(Error) -> E,
    ) -> Result<App, E> {
        let before = install_stamp(library, id);
        let is_runtime = kind == Kind::Runtime;
        let pending = match serde_json::to_vec(&Pending { id: id.into(), origin: origin.clone(), before, runtime: is_runtime }) {
            Ok(bytes) => bytes,
            Err(e) => return Err(map_err(other(e))),
        };
        if let Err(e) = write_atomic(&self.pending_path(), &pending) {
            return Err(map_err(other(e)));
        }
        let origin_repo = origin.as_ref().map(|o| o.repo.clone()).unwrap_or_default();
        let installed = install();
        let id = installed.as_ref().map_or(id, |app| app.manifest.id.as_str());
        let recorded = match &installed {
            Ok(app) if app.manifest.kind() == Kind::Runtime => {
                if origin.is_some() || library.runtime_origin_path(id).exists() {
                    Some(self.write_runtime_origin(library, id, origin))
                } else {
                    None
                }
            }
            Ok(_) if origin.is_some() || self.origins().contains_key(id) => Some(self.set_origin(id, origin)),
            _ => None,
        };
        if recorded.as_ref().is_none_or(|r| r.is_ok()) {
            let _ = fs::remove_file(self.pending_path());
        }
        let app = installed?;
        crate::inbox::describe_device(&self.prefix);
        if let Err(e) = recorded.transpose() {
            return Err(map_err(other(e)));
        }
        if app.manifest.kind() != Kind::Runtime {
            let _ = crate::local_assets::upsert_installed_rules_for_package(library, &app.manifest, &origin_repo);
        }
        Ok(app)
    }

    /// Unpacks a `.gzl` archive dropped directly into `/media/tf1/apps/` in-place into canonical
    /// `apps/<id>/` on first launch (repacking native ELF payloads into `payload.sqfs` and
    /// auto-pairing sibling `<id>-assets-<name>.gzla` files).
    ///
    /// Removes the source `.gzl` (and consumed sibling `.gzla` files) ONLY after verified
    /// installation succeeds. If required runtimes are missing and cannot be fetched (offline),
    /// returns [`DroppedGzlError::MissingRuntimeOffline`] and leaves the source `.gzl` untouched.
    pub fn unpack_dropped_gzl(&self, library: &Library, id: &str) -> Result<App, DroppedGzlError> {
        self.unpack_dropped_gzl_with_progress(library, id, &mut |_| {})
    }

    /// Unpacks a dropped `.gzl` archive from `/media/tf1/apps/` while reporting live
    /// [`Progress::Unpacking`] / [`Progress::Installing`] updates.
    pub fn unpack_dropped_gzl_with_progress(
        &self,
        library: &Library,
        id: &str,
        progress: &mut dyn FnMut(Progress),
    ) -> Result<App, DroppedGzlError> {
        progress(Progress::Unpacking(0, 0));
        let _lock = self.lock(library).map_err(|e| DroppedGzlError::Failed(e.to_string()))?;
        let apps_rw = library.apps_rw_dir();
        let Some((entry_path, is_gzl)) = library.find_app_entry_in(&apps_rw, id) else {
            return Err(DroppedGzlError::Failed(format!("{id} is not installed")));
        };
        if !is_gzl {
            return library.get(id).map_err(DroppedGzlError::Failed);
        }
        let manifest = apps::package_manifest(&entry_path).map_err(DroppedGzlError::Failed)?;
        if manifest.id != id || manifest.kind() != Kind::App {
            return Err(DroppedGzlError::Failed(format!(
                "{} does not hold app {id}",
                entry_path.display()
            )));
        }

        // Record which declared runtimes are currently missing so offline fetch errors return
        // a dedicated MissingRuntimeOffline error while preserving the source `.gzl`.
        let mut missing_runtimes: Vec<String> = Vec::new();
        for spec in manifest.runner.iter().chain(&manifest.runtimes) {
            if library.resolve_runtime(spec).is_err() && !missing_runtimes.contains(spec) {
                missing_runtimes.push(spec.clone());
            }
        }

        let current_origin = self.origin_for_kind(library, id, Kind::App);
        let asset_inputs = resolve_local_assets(library, &entry_path, &manifest, &[], current_origin.as_ref())
            .map_err(|e| DroppedGzlError::Failed(e.to_string()))?;

        // Track sibling `.gzla` files inside `apps_rw` that will be consumed by this unpack.
        let consumed_gzlas: Vec<PathBuf> = asset_inputs
            .iter()
            .filter_map(|input| match &input.source {
                apps::AssetSource::File(p) if p.parent() == Some(apps_rw.as_path()) => Some(p.clone()),
                _ => None,
            })
            .collect();

        let added = match self.ensure_local_runtimes(library, &manifest, None) {
            Ok(added) => added,
            Err(err) => {
                if !missing_runtimes.is_empty() {
                    return Err(DroppedGzlError::MissingRuntimeOffline {
                        runtimes: missing_runtimes,
                        detail: err.to_string(),
                    });
                }
                return Err(DroppedGzlError::Failed(err.to_string()));
            }
        };

        let res = self.install_recorded(library, id, Kind::App, None, || {
            library
                .install_with_assets_progress(&entry_path, &asset_inputs, &mut |stage| match stage {
                    apps::UnpackStage::Unpacking { done, total } => {
                        progress(Progress::Unpacking(done, total));
                    }
                    apps::UnpackStage::Finalizing => {
                        progress(Progress::Installing);
                    }
                })
                .map_err(|e| Error::Other(e.to_string()))
        });
        let app = match res {
            Ok(app) => app,
            Err(err) => {
                for added_id in added {
                    let _ = library.remove(&added_id);
                }
                return Err(DroppedGzlError::Failed(err.to_string()));
            }
        };

        // Verified install succeeded: remove source `.gzl` + consumed sibling `.gzla` files and
        // clear any temporary `.gzl` icon cache entry.
        let _ = fs::remove_file(&entry_path);
        for gzla in consumed_gzlas {
            let _ = fs::remove_file(gzla);
        }
        let _ = crate::sync_dir(&apps_rw);
        if !app.volume_key.is_empty() {
            let _ = fs::remove_file(
                library
                    .volume_icon_cache_dir(&app.volume_key)
                    .join(format!("{id}.png")),
            );
        }
        let _ = crate::local_assets::bind_installed_app_from_cache(
            &self.prefix,
            &app.manifest,
            &crate::local_assets::MountedVolumes::detect(),
        );
        Ok(app)
    }

    /// Reconciles `origins.json` against currently installed apps and services, pruning stale
    /// app entries whose directories were deleted externally (e.g. from PC on TF1) while
    /// preserving all installed services and all profile saves.
    pub fn reconcile_origins(&self, library: &Library) -> Vec<String> {
        let Ok(_lock) = self.lock(library) else {
            return Vec::new();
        };
        let installed = library.installed_ids_unlocked();
        let mut origins = self.origins();
        let stale: Vec<String> = origins
            .keys()
            .filter(|id| !installed.contains(*id))
            .cloned()
            .collect();
        if stale.is_empty() {
            return Vec::new();
        }
        for id in &stale {
            origins.remove(id);
        }
        let _ = self.write_origins(&origins);
        let _ = crate::local_assets::sync_local_rules(library);
        stale
    }

    /// Installs a `.gzl` file, as `gizlet install` does: the Store no longer
    /// updates what it replaces, and resolves any missing `runner`/`runtimes` dependencies.
    /// For Schema 4 `.gzl` files, automatically discovers sibling `<id>-assets-<name>.gzla`
    /// files beside `file` or reuses verified installed assets.
    pub fn install_file(&self, library: &Library, file: &Path) -> Result<App, Error> {
        self.install_file_with_assets(library, file, &[], None)
    }

    /// Installs a `.gzl` file like [`Store::install_file`], querying `channel` (e.g. dev when
    /// `--dev` was requested) for any runtime dependencies not already installed on device.
    pub fn install_file_with_channel(&self, library: &Library, file: &Path, channel: Option<Channel>) -> Result<App, Error> {
        self.install_file_with_assets(library, file, &[], channel)
    }

    /// Installs a `.gzl` file together with optional explicit `.gzla` asset pack paths
    /// (falling back to sibling `<id>-assets-<name>.gzla` files or verified installed reuse).
    pub fn install_file_with_assets(
        &self,
        library: &Library,
        file: &Path,
        explicit_assets: &[PathBuf],
        channel: Option<Channel>,
    ) -> Result<App, Error> {
        let _lock = self.lock(library)?;
        let manifest = apps::package_manifest(file).map_err(Error::Other)?;
        let id = manifest.id.clone();
        let kind = manifest.kind();
        let current_origin = self.origin_for_kind(library, &id, kind);
        let asset_inputs = resolve_local_assets(library, file, &manifest, explicit_assets, current_origin.as_ref())?;
        let added = self.ensure_local_runtimes(library, &manifest, channel)?;
        let res = self.install_recorded(library, &id, kind, None, || {
            library.install_with_assets(file, &asset_inputs).map_err(|e| Error::Other(e.to_string()))
        });
        if res.is_err() {
            for added_id in added {
                let _ = library.remove(&added_id);
            }
        } else if let Ok(app) = &res {
            let _ = crate::local_assets::bind_installed_app_from_cache(
                &self.prefix,
                &app.manifest,
                &crate::local_assets::MountedVolumes::detect(),
            );
        }
        res
    }

    /// Installs a `.gzl` file as [`Store::install_file`] does, and records `origin` as where it came
    /// from, replacing any earlier record: a desktop Launcher downloaded it from the Store and sent it
    /// over Wi-Fi, and the Store updates it from there later. The record changes under the Store's
    /// lock once the package is committed, recoverably, as a Store install's does.
    pub fn install_file_from(&self, library: &Library, file: &Path, origin: &FileOrigin) -> Result<App, Error> {
        repo_path(&origin.repo)?;
        let sha256 = origin.sha256.to_ascii_lowercase();
        if !is_sha256(&sha256) {
            return Err(Error::Other("the origin's SHA-256 is invalid".into()));
        }
        let channel = match origin.channel.as_deref() {
            None => Channel::Stable,
            Some(name) => Channel::parse(name).ok_or_else(|| Error::Other(format!("{name:?} is not a channel")))?,
        };
        let _lock = self.lock(library)?;
        // The record says which release this is: only that release's bytes are recorded as it. They are
        // copied where only the Store writes, under its lock, and that copy is checked and installed, so
        // a file replaced at `file` meanwhile (Files writes there too) is never installed as this release.
        // Copies an install cut short left (a power loss, the service stopped) go first; kept out of
        // `store/downloads/` so dependency downloads cannot purge this verified copy mid-install.
        let dir = self.wifi_staging_dir();
        fs::create_dir_all(&dir).map_err(other)?;
        let dl_dir = self.downloads_dir();
        for cleanup_dir in [&dir, &dl_dir, &self.dir.join("downloads")] {
            for entry in fs::read_dir(cleanup_dir).into_iter().flatten().flatten() {
                if entry.file_name().to_string_lossy().starts_with("wifi-") {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
        let copy = dir.join(format!("wifi-{sha256}.gzl"));
        let mut temp_copies = vec![copy.clone()];
        let installed = (|| {
            if copy_hashed(file, &copy).map_err(other)? != sha256 {
                return Err(Error::Other("the package does not match the SHA-256 its origin names".into()));
            }
            self.install_copy_from(library, file, &copy, &dir, &mut temp_copies, origin, sha256.clone(), channel)
        })();
        for tmp in temp_copies {
            let _ = fs::remove_file(&tmp);
        }
        installed
    }

    /// The rest of [`Store::install_file_from`], with its lock held, from the checked `copy`.
    #[allow(clippy::too_many_arguments)]
    fn install_copy_from(
        &self,
        library: &Library,
        original_file: &Path,
        copy: &Path,
        wifi_dir: &Path,
        temp_copies: &mut Vec<PathBuf>,
        origin: &FileOrigin,
        sha256: String,
        channel: Channel,
    ) -> Result<App, Error> {
        let manifest = apps::package_manifest(copy).map_err(Error::Other)?;
        if manifest.version != origin.version {
            return Err(Error::Other(format!("the package holds {} {}, not {}", manifest.id, manifest.version, origin.version)));
        }
        if let Some(origin_assets) = &origin.assets {
            let mut by_name: BTreeMap<&str, &OriginAsset> = BTreeMap::new();
            let unique = origin_assets.iter().all(|a| by_name.insert(a.name.as_str(), a).is_none());
            let matches = unique
                && origin_assets.iter().all(|got| {
                    manifest.assets.iter().any(|a| {
                        a.download
                            && a.name == got.name
                            && a.mount == got.mount
                            && a.sha256.as_deref() == Some(got.sha256.as_str())
                            && a.size == Some(got.size)
                    })
                });
            if !matches {
                return Err(Error::Other("the origin's assets do not match the package manifest".into()));
            }
        }
        // What the Store and a newer launcher recorded about it stays, as long as the repository does.
        let kind = manifest.kind();
        let current_origin = self.origin_for_kind(library, &manifest.id, kind);
        let mounted_volumes = if manifest.schema() >= 4 && !manifest.assets.is_empty() {
            crate::local_assets::MountedVolumes::detect()
        } else {
            crate::local_assets::MountedVolumes::default()
        };
        let mut asset_inputs = Vec::new();
        let mut installed_asset_names = std::collections::BTreeSet::new();
        if manifest.schema() >= 4 {
            let parent_dir = original_file.parent();
            for declared in &manifest.assets {
                if !declared.download {
                    continue;
                }
                let (Some(d_size), Some(d_sha256)) = (declared.size, declared.sha256.as_deref()) else {
                    return Err(Error::Other(format!("asset {} is missing size or sha256", declared.name)));
                };
                let sibling = parent_dir.map(|d| d.join(apps::asset_file(&manifest.id, &declared.name)));
                if let Some(sib) = sibling.filter(|p| fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_file())) {
                    let asset_copy = wifi_dir.join(format!("wifi-asset-{}-{d_sha256}.gzla", declared.name));
                    temp_copies.push(asset_copy.clone());
                    if copy_hashed(&sib, &asset_copy).map_err(other)? != d_sha256 {
                        return Err(Error::Other(format!(
                            "asset pack {} does not match its manifest SHA-256",
                            apps::asset_file(&manifest.id, &declared.name)
                        )));
                    }
                    installed_asset_names.insert(declared.name.clone());
                    asset_inputs.push(apps::AssetInput {
                        name: declared.name.clone(),
                        mount: declared.mount.clone(),
                        size: d_size,
                        sha256: d_sha256.to_string(),
                        source: apps::AssetSource::File(asset_copy),
                    });
                } else if current_origin
                    .as_ref()
                    .is_none_or(|o| origin_has_asset(o, &declared.name, &declared.mount, d_size, d_sha256))
                    && library.can_reuse_asset(&manifest.id, kind, &declared.name, &declared.mount, d_size, d_sha256)
                {
                    installed_asset_names.insert(declared.name.clone());
                    asset_inputs.push(apps::AssetInput {
                        name: declared.name.clone(),
                        mount: declared.mount.clone(),
                        size: d_size,
                        sha256: d_sha256.to_string(),
                        source: apps::AssetSource::Reuse,
                    });
                } else if !declared.required {
                    continue;
                } else if manifest.schema() >= 5
                    && crate::local_assets::has_ready_local_source(
                        &self.prefix,
                        &manifest.id,
                        declared,
                        &mounted_volumes,
                    )
                {
                    asset_inputs.push(apps::AssetInput {
                        name: declared.name.clone(),
                        mount: declared.mount.clone(),
                        size: d_size,
                        sha256: d_sha256.to_string(),
                        source: apps::AssetSource::LocalBypass,
                    });
                } else {
                    return Err(Error::Other(format!(
                        "missing asset pack {} for {}",
                        apps::asset_file(&manifest.id, &declared.name),
                        manifest.id
                    )));
                }
            }
        }
        let previous = current_origin.filter(|o| o.repo.eq_ignore_ascii_case(&origin.repo));
        let record = Origin {
            repo: origin.repo.clone(),
            category: origin.category.clone().or_else(|| previous.as_ref().and_then(|o| o.category.clone())),
            platform: origin.platform.clone().or_else(|| previous.as_ref().and_then(|o| o.platform.clone())),
            tags: origin
                .tags
                .clone()
                .or_else(|| previous.as_ref().and_then(|o| o.tags.clone())),
            repository_id: origin.repository_id,
            version: origin.version.clone(),
            tag: origin.tag.clone().filter(|tag| !tag.is_empty()).unwrap_or_else(|| format!("v{}", origin.version)),
            sha256,
            channel,
            assets: manifest_origin_assets(&manifest, Some(&installed_asset_names)),
            other: previous.map(|o| o.other).unwrap_or_default(),
        };
        let added = self.ensure_local_runtimes(library, &manifest, Some(channel))?;
        let res = self.install_recorded(library, &manifest.id, kind, Some(record), || {
            library.install_with_assets(copy, &asset_inputs).map_err(|e| Error::Other(e.to_string()))
        });
        if res.is_err() {
            for added_id in added {
                let _ = library.remove(&added_id);
            }
        } else if let Ok(app) = &res {
            let _ = crate::local_assets::bind_installed_app_from_cache(
                &self.prefix,
                &app.manifest,
                &mounted_volumes,
            );
        }
        res
    }

    /// Removes an app or a service, keeping every profile's data of it, and forgets its origin.
    /// Removing an app also cleans up unreferenced, unmounted runtimes; removing a referenced
    /// runtime directly is refused.
    pub fn uninstall(&self, library: &Library, id: &str) -> Result<Kind, Error> {
        let _lock = self.lock(library)?;
        let kind = library.remove(id).map_err(Error::Other)?;
        crate::inbox::describe_device(&self.prefix);
        if kind == Kind::App {
            // No profile keeps grants for it, or starts it as its launcher.
            crate::permissions::forget_everywhere(&self.prefix, id);
        }
        if kind != Kind::Runtime {
            self.set_origin(id, None).map_err(other)?;
        }
        Ok(kind)
    }

    /// Updates for the installed apps, services and runtimes that came from the Store.
    pub fn updates(&self, library: &Library) -> Result<Vec<UpdateStatus>, Error> {
        // An install cut short is recorded first, so it is checked too.
        drop(self.lock(library)?);
        let origins = self.origins();
        let services = library.services().unwrap_or_default().into_iter().map(|s| s.package);
        let mut installed: Vec<serde_json::Value> = library
            .scan()
            .into_iter()
            .chain(services)
            .filter_map(|app| {
                let origin = origins.get(app.id())?;
                // Each on its own channel: stable is named too, so a development release installed
                // before switching back is offered the stable one, older or not.
                Some(serde_json::json!({ "repo": origin.repo, "repository_id": origin.repository_id, "id": app.id(), "version": app.manifest.version, "channel": origin.channel }))
            })
            .collect();
        for rt in library.runtimes() {
            if let Some(origin) = self.runtime_origin(library, rt.id()) {
                installed.push(serde_json::json!({
                    "repo": origin.repo,
                    "repository_id": origin.repository_id,
                    "id": rt.id(),
                    "version": rt.manifest.version,
                    "channel": origin.channel,
                }));
            }
        }
        if installed.is_empty() {
            return Ok(Vec::new());
        }
        let api = self.api();
        #[derive(Deserialize)]
        struct Answer {
            gizlets: Vec<UpdateStatus>,
        }
        // The device's own target first; what has no package for it is asked again for the
        // others it runs (static musl), as installing does.
        let mut statuses: Vec<UpdateStatus> = Vec::new();
        let mut ask: Vec<serde_json::Value> = installed;
        for target in apps::device_targets() {
            if ask.is_empty() {
                break;
            }
            let body = serde_json::json!({ "target": target, "tier": apps::device_tier(), "split": 2, "installed": ask });
            let answer: Answer = serde_json::from_slice(&self.post_json(&format!("{api}/v1/updates"), &body.to_string(), JSON_LIMIT)?).map_err(other)?;
            statuses.retain(|u| !answer.gizlets.iter().any(|a| a.id == u.id));
            ask.retain(|one| answer.gizlets.iter().any(|u| u.status == "no_package" && one["id"] == u.id.as_str()));
            statuses.extend(answer.gizlets);
        }
        let _lock = self.lock(library)?;
        let mut current = self.origins();
        let mut changed = false;
        for update in &statuses {
            if !matches!(update.status.as_str(), "current" | "update") {
                continue;
            }
            if let Some(origin) = current.get_mut(&update.id) {
                if Some(&*origin) == origins.get(&update.id) && origin.repo.eq_ignore_ascii_case(&update.repo) {
                    if update.category.is_some() && origin.category != update.category {
                        origin.category.clone_from(&update.category);
                        changed = true;
                    }
                    if update.platform.is_some() && origin.platform != update.platform {
                        origin.platform.clone_from(&update.platform);
                        changed = true;
                    }
                    if let Some(tags) = &update.tags {
                        if origin.tags.as_ref() != Some(tags) {
                            origin.tags = Some(tags.clone());
                            changed = true;
                        }
                    }
                }
            }
        }
        if changed {
            self.write_origins(&current).map_err(other)?;
        }
        // Kept for the tiles' Needs update badges until the next check, offline and across restarts.
        if let Err(error) = self.write_minimums(&minimums_of(&statuses)) {
            eprintln!("gizlet store: cannot keep the minimum versions: {error}");
        }
        Ok(statuses)
    }

    /// The lowest versions that run without root, by app or service ID, as the last update check named them.
    pub fn minimums(&self) -> BTreeMap<String, Minimum> {
        fs::read(self.dir.join(MINIMUMS)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    fn write_minimums(&self, minimums: &BTreeMap<String, Minimum>) -> std::io::Result<()> {
        if minimums.is_empty() && !self.dir.join(MINIMUMS).exists() {
            return Ok(());
        }
        write_atomic(&self.dir.join(MINIMUMS), &serde_json::to_vec_pretty(minimums).unwrap_or_default())
    }

    /// Origins of the apps and services installed from the Store, by package ID.
    pub fn origins(&self) -> BTreeMap<String, Origin> {
        fs::read(self.dir.join("origins.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    /// Origins of every Store-installed package: apps, services, and shared runtimes.
    pub fn all_origins(&self, library: &Library) -> BTreeMap<String, Origin> {
        let mut out = self.origins();
        let Ok(entries) = fs::read_dir(library.runtimes_dir()) else { return out };
        for entry in entries.flatten() {
            let Some(id) = entry.file_name().to_str().map(str::to_owned) else { continue };
            if id.starts_with('.') || !apps::is_valid_id(&id) {
                continue;
            }
            if let Some(origin) = self.runtime_origin(library, &id) {
                out.insert(id, origin);
            }
        }
        out
    }

    pub fn origin(&self, id: &str) -> Option<Origin> {
        self.origins().remove(id)
    }

    /// The channel the Store follows for the installed gizlet `id`.
    pub fn channel(&self, id: &str) -> Channel {
        self.origin(id).map(|o| o.channel).unwrap_or_default()
    }

    fn set_origin(&self, id: &str, origin: Option<Origin>) -> std::io::Result<()> {
        let mut origins = self.origins();
        match origin {
            Some(origin) => origins.insert(id.into(), origin),
            None => origins.remove(id),
        };
        self.write_origins(&origins)
    }

    fn write_origins(&self, origins: &BTreeMap<String, Origin>) -> std::io::Result<()> {
        write_atomic(&self.dir.join("origins.json"), &serde_json::to_vec_pretty(origins).unwrap_or_default())
    }

    /// Reads `<runtimes>/<id>/origin.json`, if present.
    pub fn runtime_origin(&self, library: &Library, id: &str) -> Option<Origin> {
        fs::read(library.runtime_origin_path(id)).ok().and_then(|b| serde_json::from_slice(&b).ok())
    }

    fn origin_for_kind(&self, library: &Library, id: &str, kind: Kind) -> Option<Origin> {
        if kind == Kind::Runtime {
            self.runtime_origin(library, id)
        } else {
            self.origin(id)
        }
    }

    fn write_runtime_origin(&self, library: &Library, id: &str, origin: Option<Origin>) -> std::io::Result<()> {
        let path = library.runtime_origin_path(id);
        match origin {
            Some(origin) => {
                if !path.parent().is_some_and(Path::is_dir) {
                    return Ok(());
                }
                write_atomic(&path, &serde_json::to_vec_pretty(&origin).unwrap_or_default())?;
                crate::accounts::set_mode(&path, 0o644)
            }
            None => match fs::remove_file(&path) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e),
            },
        }
    }

    /// Folder holding cached Store PNG artwork.
    pub fn cache_dir(&self) -> PathBuf {
        self.dir.join("cache")
    }

    /// Expected on-disk cache path for `url`.
    pub fn cache_path(&self, url: &str) -> PathBuf {
        self.cache_dir().join(format!("{}.png", &sha256_hex(url.as_bytes())[..32]))
    }

    /// Scans the art cache directory once into an in-memory set of cached PNG paths.
    pub fn scan_cache(&self) -> HashSet<PathBuf> {
        fs::read_dir(self.cache_dir())
            .into_iter()
            .flatten()
            .flatten()
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(".png"))
            .map(|entry| entry.path())
            .collect()
    }

    /// A PNG of store art on the card, downloading it the first time; the
    /// cache keeps the most recently downloaded up to its limit.
    pub fn image(&self, url: &str) -> Result<PathBuf, Error> {
        let dir = self.cache_dir();
        let path = self.cache_path(url);
        if path.is_file() {
            return Ok(path);
        }
        let url = self.asset_url(url);
        let (status, bytes) = http_get_image(&url, IMAGE_LIMIT)?;
        if !(200..300).contains(&status) {
            return Err(if status >= 500 {
                Error::Offline
            } else {
                Error::Other(format!("image download failed (HTTP {status})"))
            });
        }
        if !bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
            return Err(Error::Other("not a PNG".into()));
        }
        fs::create_dir_all(&dir).map_err(other)?;
        let tmp = dir.join(format!(".{}-{:?}.tmp", std::process::id(), std::thread::current().id()).replace(['(', ')'], ""));
        fs::write(&tmp, &bytes).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            other(e)
        })?;
        if let Err(e) = fs::rename(&tmp, &path) {
            let _ = fs::remove_file(&tmp);
            return Err(other(e));
        }
        maybe_prune(&IMAGE_BYTES_SINCE_PRUNE, &dir, bytes.len() as u64, CACHE_LIMIT);
        Ok(path)
    }
}

/// Runs [`prune`] when `counter` crosses [`PRUNE_EVERY_BYTES`]. Starting `counter`
/// at `PRUNE_EVERY_BYTES` ensures every fresh launcher process enforces `limit`
/// on its first download while throttling subsequent prunes within a session.
fn maybe_prune(counter: &AtomicU64, dir: &Path, added: u64, limit: u64) -> bool {
    let prev = counter.fetch_add(added, Ordering::AcqRel);
    if prev.saturating_add(added) >= PRUNE_EVERY_BYTES
        && counter.swap(0, Ordering::AcqRel) >= PRUNE_EVERY_BYTES
    {
        prune(dir, limit);
        true
    } else {
        false
    }
}

/// Deletes the least recently used files until the folder fits in `limit`.
fn prune(dir: &Path, limit: u64) {
    let mut files: Vec<(SystemTime, u64, PathBuf)> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".png"))
        .filter_map(|e| {
            let m = e.metadata().ok()?;
            Some((m.modified().unwrap_or(SystemTime::UNIX_EPOCH), m.len(), e.path()))
        })
        .collect();
    let mut total: u64 = files.iter().map(|f| f.1).sum();
    files.sort();
    for (_, len, path) in files {
        if total <= limit {
            break;
        }
        if fs::remove_file(&path).is_ok() {
            total -= len;
        }
    }
}

/// The package a device of `target` and `tier` installs: its own target before a static musl one,
/// its own tier before `lite` on a `full` device.
fn package_for<'a>(packages: &'a [Package], target: &str, tier: &str) -> Option<&'a Package> {
    let fits = |p: &&Package| apps::runs_here(&p.target, target) && (p.tier == "lite" || tier == "full");
    let rank = |p: &&Package| (p.target != target, p.tier != tier);
    packages.iter().filter(fits).min_by_key(rank)
}

/// Extracts a deduplicated list of cards from a legacy `featured.json` payload
/// (`hero` + `staff-picks`, falling back to any other sections) for seamless upgrades.
pub fn extract_legacy_featured(featured: &Featured) -> Vec<Summary> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut out: Vec<Summary> = Vec::new();
    let picks = featured.sections.iter().filter(|s| s.id == "staff-picks").flat_map(|s| &s.gizlets);
    for g in featured.hero.iter().chain(picks) {
        if !g.is_runtime() && seen.insert(g.repo.to_ascii_lowercase()) {
            out.push(g.clone());
        }
    }
    if out.is_empty() {
        for g in featured.sections.iter().flat_map(|s| &s.gizlets) {
            if !g.is_runtime() && seen.insert(g.repo.to_ascii_lowercase()) {
                out.push(g.clone());
            }
        }
    }
    sort_by_default(&mut out);
    out
}

fn origin_has_asset(origin: &Origin, name: &str, mount: &str, size: u64, sha256: &str) -> bool {
    origin.assets.as_deref().is_some_and(|list| {
        list.iter()
            .any(|a| a.name == name && a.mount == mount && a.size == size && a.sha256 == sha256)
    })
}

fn manifest_origin_assets(
    manifest: &apps::Manifest,
    installed_names: Option<&std::collections::BTreeSet<String>>,
) -> Option<Vec<OriginAsset>> {
    let list: Vec<OriginAsset> = manifest
        .assets
        .iter()
        .filter(|a| a.download)
        .filter(|a| installed_names.is_none_or(|set| set.contains(&a.name)))
        .filter_map(|a| {
            Some(OriginAsset {
                name: a.name.clone(),
                mount: a.mount.clone(),
                sha256: a.sha256.clone()?,
                size: a.size?,
            })
        })
        .collect();
    (!list.is_empty()).then_some(list)
}

fn resolve_local_assets(
    library: &Library,
    gzl_file: &Path,
    manifest: &apps::Manifest,
    explicit_assets: &[PathBuf],
    current_origin: Option<&Origin>,
) -> Result<Vec<apps::AssetInput>, Error> {
    if manifest.schema() < 4 {
        if !explicit_assets.is_empty() {
            return Err(Error::Other("only schema 4 and 5 packages accept .gzla asset packs".into()));
        }
        return Ok(Vec::new());
    }
    let mut by_name: BTreeMap<String, PathBuf> = BTreeMap::new();
    for path in explicit_assets {
        let meta = apps::asset_pack_meta(path).map_err(Error::Other)?;
        if meta.id != manifest.id {
            return Err(Error::Other(format!(
                "{} belongs to {}, not {}",
                path.display(),
                meta.id,
                manifest.id
            )));
        }
        let Some(declared) = manifest.assets.iter().find(|a| a.name == meta.name) else {
            return Err(Error::Other(format!(
                "asset pack {:?} is not declared by {}",
                meta.name, manifest.id
            )));
        };
        if !declared.download {
            return Err(Error::Other(format!(
                "asset slot {:?} of {} is local-only (download = false)",
                meta.name, manifest.id
            )));
        }
        if by_name.insert(meta.name.clone(), path.clone()).is_some() {
            return Err(Error::Other(format!("asset pack {:?} was supplied twice", meta.name)));
        }
    }
    let parent_dir = gzl_file.parent();
    let kind = manifest.kind();
    let mounted_volumes = crate::local_assets::MountedVolumes::detect();
    let mut out = Vec::with_capacity(manifest.assets.len());
    for declared in &manifest.assets {
        if !declared.download {
            continue;
        }
        let (Some(d_size), Some(d_sha256)) = (declared.size, declared.sha256.as_deref()) else {
            return Err(Error::Other(format!("asset {} is missing size or sha256", declared.name)));
        };
        let source = if let Some(path) = by_name.remove(&declared.name) {
            apps::AssetSource::File(path)
        } else if let Some(sib) = parent_dir
            .map(|d| d.join(apps::asset_file(&manifest.id, &declared.name)))
            .filter(|p| fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_file()))
        {
            apps::AssetSource::File(sib)
        } else if current_origin
            .is_none_or(|o| origin_has_asset(o, &declared.name, &declared.mount, d_size, d_sha256))
            && library.can_reuse_asset(&manifest.id, kind, &declared.name, &declared.mount, d_size, d_sha256)
        {
            apps::AssetSource::Reuse
        } else if !declared.required {
            continue;
        } else if manifest.schema() >= 5
            && crate::local_assets::has_ready_local_source(
                library.prefix(),
                &manifest.id,
                declared,
                &mounted_volumes,
            )
        {
            apps::AssetSource::LocalBypass
        } else {
            return Err(Error::Other(format!(
                "missing asset pack {} for {}",
                apps::asset_file(&manifest.id, &declared.name),
                manifest.id
            )));
        };
        out.push(apps::AssetInput {
            name: declared.name.clone(),
            mount: declared.mount.clone(),
            size: d_size,
            sha256: d_sha256.to_string(),
            source,
        });
    }
    Ok(out)
}

fn kind_of(kind: &str) -> Result<Kind, Error> {
    match kind {
        "app" => Ok(Kind::App),
        "service" => Ok(Kind::Service),
        "runtime" => Ok(Kind::Runtime),
        other => Err(Error::Other(format!("this device cannot install a {other}"))),
    }
}

/// Whether `kind` may replace `installed`, the installed `id`: an app only an app and a service
/// only a service, which the library keeps apart. Where it came from does not matter.
fn check_kind(installed: Option<&App>, id: &str, kind: Kind) -> Result<(), Error> {
    match installed {
        Some(installed) if installed.manifest.kind() != kind => {
            Err(Error::Other(format!("{id} is installed as {}; uninstall it first", apps::kind_word(installed.manifest.kind()))))
        }
        _ => Ok(()),
    }
}

fn repo_path(repo: &str) -> Result<&str, Error> {
    if is_repo(repo) { Ok(repo) } else { Err(Error::Other(format!("{repo:?} is not a repository"))) }
}

/// Whether `repo` is a gizlet's key as the Store names one: a GitHub repository,
/// `github.com/<owner>/<repo>`, or a hosted gizlet, `gizlet.io/<owner>/<slug>` ([`is_hosted`]).
pub fn is_repo(repo: &str) -> bool {
    let Some(path) = repo.strip_prefix("github.com/") else { return is_hosted(repo) };
    path.split_once('/').is_some_and(|(owner, name)| {
        [owner, name].iter().all(|part| {
            !part.is_empty() && !matches!(*part, "." | "..") && part.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        })
    })
}

/// Whether `repo` is a hosted gizlet's key, `gizlet.io/<owner>/<slug>` in lower case: `owner` an
/// account's handle (GitHub's user-name rules: letters, digits and single inner hyphens, at most
/// 39), `slug` GitHub's repository-name rules (`[a-z0-9._-]`, at most 100, not `.` or `..`). The
/// host names the gizlet, not where to reach it: a device on a mirror keeps the key, and asks the
/// mirror's API about it.
pub fn is_hosted(repo: &str) -> bool {
    let Some((owner, slug)) = repo.strip_prefix("gizlet.io/").and_then(|path| path.split_once('/')) else { return false };
    let handle = (1..=39).contains(&owner.len())
        && owner.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !owner.starts_with('-')
        && !owner.ends_with('-')
        && !owner.contains("--");
    let slug_ok = (1..=100).contains(&slug.len())
        && slug.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
        && !matches!(slug, "." | "..");
    handle && slug_ok
}

/// Where a gizlet comes from as the device shows it: `<owner>/<repo>` of a GitHub repository,
/// `<owner>/<slug>` of a hosted gizlet.
pub fn source_name(repo: &str) -> &str {
    repo.strip_prefix("github.com/").or_else(|| repo.strip_prefix("gizlet.io/")).unwrap_or(repo)
}

fn is_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_package_metadata(sha256: &str, size: u64) -> bool {
    is_sha256(sha256) && (1..=PACKAGE_LIMIT).contains(&size)
}

/// Percent-encodes a query parameter.
pub fn encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// curl's exit codes for a network that is down or unreachable.
fn offline(code: i32) -> bool {
    matches!(code, 5 | 6 | 7 | 28 | 35 | 52 | 55 | 56)
}

/// HTTPS only, unless `GIZLET_MIRROR` itself points at a plain HTTP origin.
fn curl(url: &str) -> Command {
    let mut curl = Command::new("curl");
    let proto = if sites::allow_plain_http(url) { "=http,https" } else { "=https" };
    curl.args(["-q", "-sS", "-L", "--max-redirs", "3", "--proto", proto, "--proto-redir", proto, "--connect-timeout", "10", "-A", crate::http::user_agent()]);
    crate::process::isolate_child(&mut curl);
    curl
}

struct HttpSpec {
    method: reqwest::Method,
    url: String,
    accept: Option<&'static str>,
    headers: Vec<(String, String)>,
    body: Option<String>,
    limit: u64,
    timeout: Duration,
    follow_redirects: bool,
}

type HttpFullResult = Result<(u16, Vec<u8>, Option<String>), Error>;
type HttpBatchResult = Vec<Result<(u16, Vec<u8>), Error>>;

enum HttpMsg {
    One {
        spec: HttpSpec,
        reply: std::sync::mpsc::Sender<HttpFullResult>,
    },
    Batch {
        specs: Vec<HttpSpec>,
        reply: std::sync::mpsc::Sender<HttpBatchResult>,
    },
}

struct StoreHttp {
    tx: tokio::sync::mpsc::UnboundedSender<HttpMsg>,
}

static STORE_HTTP: OnceLock<Result<StoreHttp, String>> = OnceLock::new();

fn store_http() -> Result<&'static StoreHttp, Error> {
    STORE_HTTP
        .get_or_init(|| {
            crate::ai::gateway::install_tls();
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<HttpMsg>();
            let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<(), String>>();
            std::thread::Builder::new()
                .name("store-http".into())
                .spawn(move || {
                    let runtime = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                        Ok(rt) => rt,
                        Err(e) => {
                            let _ = ready_tx.send(Err(format!("cannot start store HTTP runtime: {e}")));
                            return;
                        }
                    };
                    let client = match reqwest::Client::builder()
                        .redirect(reqwest::redirect::Policy::none())
                        .connect_timeout(Duration::from_secs(10))
                        .pool_idle_timeout(Duration::from_secs(60))
                        .pool_max_idle_per_host(6)
                        .user_agent(crate::http::user_agent())
                        .proxy(reqwest::Proxy::from_env())
                        .build()
                    {
                        Ok(c) => c,
                        Err(e) => {
                            let _ = ready_tx.send(Err(format!("cannot build store HTTP client: {e}")));
                            return;
                        }
                    };
                    let _ = ready_tx.send(Ok(()));
                    runtime.block_on(async move {
                        while let Some(msg) = rx.recv().await {
                            let client = client.clone();
                            match msg {
                                HttpMsg::One { spec, reply } => {
                                    tokio::spawn(async move {
                                        let res = run_http_job(client, &spec).await;
                                        let _ = reply.send(res);
                                    });
                                }
                                HttpMsg::Batch { specs, reply } => {
                                    tokio::spawn(async move {
                                        let futs = specs.iter().map(|spec| async {
                                            run_http_job(client.clone(), spec)
                                                .await
                                                .map(|(status, body, _etag)| (status, body))
                                        });
                                        let results = futures_util::future::join_all(futs).await;
                                        let _ = reply.send(results);
                                    });
                                }
                            }
                        }
                    });
                })
                .map_err(|e| format!("cannot spawn store HTTP thread: {e}"))?;
            ready_rx
                .recv()
                .map_err(|_| "store HTTP worker exited early".to_string())??;
            Ok(StoreHttp { tx })
        })
        .as_ref()
        .map_err(|e| Error::Other(e.clone()))
}

fn check_http_scheme(url: &reqwest::Url, allow_http: bool) -> Result<(), Error> {
    match url.scheme() {
        "https" => Ok(()),
        "http" if allow_http => Ok(()),
        other => Err(Error::Other(format!("unsupported protocol {other}"))),
    }
}

fn map_reqwest_error(e: reqwest::Error) -> Error {
    if e.is_timeout() || e.is_connect() || e.is_request() || e.is_body() {
        Error::Offline
    } else {
        Error::Other(format!("request failed: {e}"))
    }
}

async fn run_http_job(client: reqwest::Client, job: &HttpSpec) -> Result<(u16, Vec<u8>, Option<String>), Error> {
    let allow_http = sites::allow_plain_http(&job.url);
    let mut current = reqwest::Url::parse(&job.url).map_err(|e| Error::Other(format!("invalid URL: {e}")))?;
    check_http_scheme(&current, allow_http)?;
    let initial_origin = current.origin();
    let mut same_origin = true;
    let mut method = job.method.clone();
    let mut body = job.body.clone();
    let max_hops = if job.follow_redirects { MAX_REDIRECTS } else { 0 };

    let fut = async {
        for hop in 0..=max_hops {
            let mut req = client.request(method.clone(), current.clone());
            if let Some(accept) = job.accept {
                req = req.header(reqwest::header::ACCEPT, accept);
            }
            for (name, value) in &job.headers {
                if !same_origin
                    && (name.eq_ignore_ascii_case("x-gizlet-device")
                        || name.eq_ignore_ascii_case("authorization"))
                {
                    continue;
                }
                req = req.header(name.as_str(), value.as_str());
            }
            if let Some(payload) = &body {
                req = req
                    .header(reqwest::header::CONTENT_TYPE, "application/json")
                    .body(payload.clone());
            }
            let mut response = req.send().await.map_err(map_reqwest_error)?;
            let status = response.status();
            if status.is_redirection() {
                if !job.follow_redirects {
                    return Err(Error::Other("refused redirect on credentialed request".into()));
                }
                if let Some(location) = response
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                {
                    if hop == max_hops {
                        return Err(Error::Other("too many redirects".into()));
                    }
                    let next = current.join(location).map_err(|e| Error::Other(format!("bad redirect: {e}")))?;
                    check_http_scheme(&next, sites::allow_plain_http(next.as_str()))?;
                    if matches!(status.as_u16(), 301..=303) && method == reqwest::Method::POST {
                        method = reqwest::Method::GET;
                        body = None;
                    }
                    current = next;
                    same_origin = same_origin && current.origin() == initial_origin;
                    continue;
                }
            }
            let etag = response
                .headers()
                .get(reqwest::header::ETAG)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            if response.content_length().is_some_and(|len| len > job.limit) {
                return Err(Error::Other("response exceeds size limit".into()));
            }
            let mut out = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(map_reqwest_error)? {
                if (out.len() as u64).saturating_add(chunk.len() as u64) > job.limit {
                    return Err(Error::Other("response exceeds size limit".into()));
                }
                out.extend_from_slice(&chunk);
            }
            return Ok((status.as_u16(), out, etag));
        }
        Err(Error::Other("too many redirects".into()))
    };

    tokio::time::timeout(job.timeout, fut).await.unwrap_or(Err(Error::Offline))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn http_exchange_with(
    method: reqwest::Method,
    url: &str,
    accept: Option<&'static str>,
    headers: Vec<(String, String)>,
    body: Option<String>,
    limit: u64,
    timeout: Duration,
    follow_redirects: bool,
) -> Result<(u16, Vec<u8>), Error> {
    let (status, out, _etag) = http_exchange_full(
        method,
        url,
        accept,
        headers,
        body,
        limit,
        timeout,
        follow_redirects,
    )?;
    Ok((status, out))
}

#[allow(clippy::too_many_arguments)]
fn http_exchange_full(
    method: reqwest::Method,
    url: &str,
    accept: Option<&'static str>,
    headers: Vec<(String, String)>,
    body: Option<String>,
    limit: u64,
    timeout: Duration,
    follow_redirects: bool,
) -> Result<(u16, Vec<u8>, Option<String>), Error> {
    let allow_http = sites::allow_plain_http(url);
    let parsed = reqwest::Url::parse(url).map_err(|e| Error::Other(format!("invalid URL: {e}")))?;
    check_http_scheme(&parsed, allow_http)?;
    let http = store_http()?;
    let (reply_tx, reply_rx) = std::sync::mpsc::channel();
    http.tx
        .send(HttpMsg::One {
            spec: HttpSpec {
                method,
                url: url.to_string(),
                accept,
                headers,
                body,
                limit,
                timeout,
                follow_redirects,
            },
            reply: reply_tx,
        })
        .map_err(|_| Error::Other("store HTTP worker unavailable".into()))?;
    reply_rx
        .recv()
        .map_err(|_| Error::Other("store HTTP worker dropped request".into()))?
}

fn http_exchange(
    method: reqwest::Method,
    url: &str,
    accept: Option<&'static str>,
    body: Option<String>,
    limit: u64,
    timeout: Duration,
) -> Result<(u16, Vec<u8>), Error> {
    http_exchange_with(method, url, accept, Vec::new(), body, limit, timeout, true)
}

fn get_many(urls: &[String], headers_per_url: &[Vec<(String, String)>], limit: u64) -> Vec<Result<Vec<u8>, Error>> {
    let http = match store_http() {
        Ok(http) => http,
        Err(err) => return urls.iter().map(|_| Err(err.clone())).collect(),
    };
    let mut specs = Vec::with_capacity(urls.len());
    for (i, url) in urls.iter().enumerate() {
        let allow_http = sites::allow_plain_http(url);
        if let Err(err) = reqwest::Url::parse(url)
            .map_err(|e| Error::Other(format!("invalid URL: {e}")))
            .and_then(|parsed| check_http_scheme(&parsed, allow_http))
        {
            return urls.iter().map(|_| Err(err.clone())).collect();
        }
        specs.push(HttpSpec {
            method: reqwest::Method::GET,
            url: url.clone(),
            accept: Some("application/json"),
            headers: headers_per_url.get(i).cloned().unwrap_or_default(),
            body: None,
            limit,
            timeout: Duration::from_secs(30),
            follow_redirects: true,
        });
    }
    let (reply_tx, reply_rx) = std::sync::mpsc::channel();
    if http.tx.send(HttpMsg::Batch { specs, reply: reply_tx }).is_err() {
        return urls.iter().map(|_| Err(Error::Other("store HTTP worker unavailable".into()))).collect();
    }
    match reply_rx.recv() {
        Ok(results) => results
            .into_iter()
            .map(|res| res.and_then(|(status, out)| json_status(status, out)))
            .collect(),
        Err(_) => urls.iter().map(|_| Err(Error::Other("store HTTP worker dropped request".into()))).collect(),
    }
}

fn http_get_image(url: &str, limit: u64) -> Result<(u16, Vec<u8>), Error> {
    http_exchange(reqwest::Method::GET, url, None, None, limit, Duration::from_secs(60))
}

pub(super) fn json_status(status: u16, out: Vec<u8>) -> Result<Vec<u8>, Error> {
    if (200..300).contains(&status) {
        return Ok(out);
    }
    #[derive(Deserialize)]
    struct Problem {
        code: String,
        message: String,
    }
    #[derive(Deserialize)]
    struct Wrapped {
        error: Problem,
    }
    match serde_json::from_slice::<Wrapped>(&out) {
        Ok(w) => Err(Error::Api { status, code: w.error.code, message: w.error.message }),
        Err(_) => Err(unexplained(status)),
    }
}

/// An answer without the API's error: the server is down, or answered something else.
pub(super) fn unexplained(status: u16) -> Error {
    if status >= 500 || status == 0 {
        Error::Offline
    } else {
        Error::Api { status, code: "http".into(), message: format!("gizlet.io answered {status}") }
    }
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// Copies `from` to `to`, replacing it, and returns the SHA-256 of the bytes written: those of the copy.
fn copy_hashed(from: &Path, to: &Path) -> std::io::Result<String> {
    let mut source = File::open(from)?;
    let mut target = File::create(to)?;
    let mut digest = Sha256::new();
    let mut block = vec![0u8; 128 * 1024];
    loop {
        let n = source.read(&mut block)?;
        if n == 0 {
            break;
        }
        digest.update(&block[..n]);
        target.write_all(&block[..n])?;
    }
    target.sync_all()?;
    Ok(digest.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

fn sha256_file(path: &Path) -> std::io::Result<String> {
    let mut file = File::open(path)?;
    let mut digest = Sha256::new();
    let mut block = vec![0u8; 128 * 1024];
    loop {
        let n = file.read(&mut block)?;
        if n == 0 {
            break;
        }
        digest.update(&block[..n]);
    }
    Ok(digest.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

const META_CACHE_MAX_FILES: usize = 48;
const META_CACHE_MAX_BYTES: u64 = 4 * 1024 * 1024;

fn browse_cache_filename(query: &CatalogQuery) -> String {
    let mut digest = Sha256::new();
    digest.update(b"browse-v2\0");
    digest.update(match query.awesome {
        Some(true) => b"1\0",
        Some(false) => b"0\0",
        None => b"-\0",
    });
    digest.update(match query.hero {
        Some(true) => b"1\0",
        Some(false) => b"0\0",
        None => b"-\0",
    });
    for field in [query.kind.as_deref(), query.category.as_deref(), query.platform.as_deref()] {
        if let Some(v) = field.map(str::trim) {
            digest.update(v.as_bytes());
        }
        digest.update(b"\0");
    }
    digest.update(query.sort.as_str().as_bytes());
    digest.update(b"\0");
    let mut tags: Vec<&str> = query.tags.iter().map(|t| t.trim()).filter(|t| !t.is_empty()).collect();
    tags.sort_unstable();
    tags.dedup();
    for tag in tags {
        digest.update(tag.as_bytes());
        digest.update(b"\0");
    }
    digest.update(query.limit.to_le_bytes());
    let hash = digest.finalize();
    let hex: String = hash[..8].iter().map(|b| format!("{b:02x}")).collect();
    format!("browse-{hex}.json")
}

fn prune_meta_cache(dir: &Path, keep_name: &str) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    let mut files: Vec<(PathBuf, u64, std::time::SystemTime)> = Vec::new();
    let mut total = 0u64;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Ok(meta) = entry.metadata() else { continue };
        let len = meta.len();
        total = total.saturating_add(len);
        let mtime = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
        files.push((path, len, mtime));
    }
    if files.len() <= META_CACHE_MAX_FILES && total <= META_CACHE_MAX_BYTES {
        return;
    }
    files.sort_by_key(|(_, _, t)| *t);
    let mut count = files.len();
    for (path, len, _) in files {
        if count <= META_CACHE_MAX_FILES && total <= META_CACHE_MAX_BYTES {
            break;
        }
        if path.file_name().and_then(|n| n.to_str()) == Some(keep_name) {
            continue;
        }
        if fs::remove_file(&path).is_ok() {
            total = total.saturating_sub(len);
            count = count.saturating_sub(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_accepts_native_packages_through_two_gib() {
        let hash = "a".repeat(64);
        assert!(valid_package_metadata(&hash, 1));
        assert!(valid_package_metadata(&hash, (1 << 30) + 1));
        assert!(valid_package_metadata(&hash, 1 << 31));
        assert!(!valid_package_metadata(&hash, (1 << 31) + 1));
        assert!(!valid_package_metadata(&hash, 0));
        assert!(!valid_package_metadata("bad hash", 1 << 31));
    }

    #[test]
    fn picks_the_package_the_installer_runs() {
        let pkg = |target: &str, tier: &str| Package { file: format!("{target}-{tier}"), target: target.into(), tier: tier.into(), size: None, sha256: None, url: None, assets: None };
        let gnu = "aarch64-unknown-linux-gnu";
        let musl_only = [pkg("aarch64-unknown-linux-musl", "lite"), pkg("x86_64-unknown-linux-gnu", "lite")];
        assert_eq!(package_for(&musl_only, gnu, "lite").unwrap().file, "aarch64-unknown-linux-musl-lite");
        let both = [pkg("aarch64-unknown-linux-musl", "lite"), pkg(gnu, "full"), pkg(gnu, "lite")];
        assert_eq!(package_for(&both, gnu, "lite").unwrap().file, "aarch64-unknown-linux-gnu-lite");
        assert_eq!(package_for(&both, gnu, "full").unwrap().file, "aarch64-unknown-linux-gnu-full");
        assert!(package_for(&[pkg(gnu, "full")], gnu, "lite").is_none());
    }

    #[test]
    fn default_score_matches_server_formula_and_parses_iso_timestamps() {
        let now = parse_iso_ms("2026-12-14T00:00:00.000Z").unwrap();
        assert_eq!(parse_iso_ms("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_iso_ms("1970-01-02T01:02:03.456Z"), Some((86_400 + 3_600 + 120 + 3) * 1_000 + 456));
        assert_eq!(parse_iso_ms("not-a-date"), None);

        let g = |repo: &str, fame: u64, created: Option<&str>, updated: Option<&str>| {
            serde_json::from_value::<Summary>(serde_json::json!({
                "repo": repo, "id": format!("dev.a.{repo}"), "name": repo,
                "fame": fame, "created_at": created, "updated_at": updated,
            }))
            .unwrap()
        };
        let old_mid = g("old-mid", 85, Some("2026-11-04T00:00:00.000Z"), Some("2026-11-04T00:00:00.000Z"));
        let brand_new = g("brand-new", 50, Some("2026-12-14T00:00:00.000Z"), Some("2026-12-14T00:00:00.000Z"));
        let classic = g("classic", 500, Some("2026-11-04T00:00:00.000Z"), Some("2026-11-04T00:00:00.000Z"));
        let mut items = vec![old_mid, brand_new, classic];
        sort_by_default_at(&mut items, now);
        assert_eq!(
            items.iter().map(|s| s.repo.as_str()).collect::<Vec<_>>(),
            ["classic", "brand-new", "old-mid"]
        );

        // Missing created_at degrades gracefully (fame + update pulse only).
        let legacy = g("legacy", 200, None, None);
        assert!((default_score_at(&legacy, now) - 50.0).abs() < 1e-6);
    }

    #[test]
    fn encodes_queries() {
        assert_eq!(encode("rocket snail/火"), "rocket%20snail%2F%E7%81%AB");
        assert_eq!(encode("a-b_c.d~"), "a-b_c.d~");
    }

    #[test]
    fn accepts_only_repositories() {
        assert!(repo_path("github.com/gizlet/overeaten").is_ok());
        assert!(repo_path("github.com/gizlet/../x").is_err());
        assert!(repo_path("github.com/gizlet").is_err());
        assert!(repo_path("github.com/a/b?x=1").is_err());
        assert!(repo_path("github.com/gizlet/..").is_err());
        assert!(repo_path("github.com/./x").is_err());
    }

    #[test]
    fn accepts_hosted_gizlets() {
        for key in ["gizlet.io/idy/rocket-snail", "gizlet.io/a-b/x.y_z-1", "gizlet.io/0/.hidden", &format!("gizlet.io/{}/{}", "a".repeat(39), "s".repeat(100))] {
            assert!(is_repo(key) && is_hosted(key), "{key}");
            assert_eq!(repo_path(key).unwrap(), key);
        }
        for key in [
            "gizlet.io/idy", "gizlet.io/idy/", "gizlet.io//x", "gizlet.io/idy/rocket-snail/x", "gizlet.io/idy/..", "gizlet.io/idy/.",
            "gizlet.io/Idy/rocket-snail", "gizlet.io/idy/Rocket-Snail", "gizlet.io/-idy/x", "gizlet.io/idy-/x", "gizlet.io/a--b/x",
            "gizlet.io/a_b/x", "gizlet.io/a.b/x", "gizlet.io/idy/a b", "gizlet.io/idy/a?b", "https://gizlet.io/idy/x", "gizlet.cc/idy/x",
            "www.gizlet.io/idy/x", "gizlet.io/rocket", &format!("gizlet.io/{}/x", "a".repeat(40)), &format!("gizlet.io/idy/{}", "s".repeat(101)),
        ] {
            assert!(!is_repo(key), "{key}");
            assert!(repo_path(key).is_err(), "{key}");
        }
        assert!(!is_hosted("github.com/idy/rocket-snail"));
        assert_eq!(source_name("github.com/gizlet/overeaten"), "gizlet/overeaten");
        assert_eq!(source_name("gizlet.io/idy/rocket-snail"), "idy/rocket-snail");
    }

    /// A hosted gizlet's package from a desktop Launcher installs under its `gizlet.io/...` key and
    /// Gizlet's repository id. Another repository's package with its ID replaces it, as a renamed
    /// repository's does, and each install overwrites the record; saves stay.
    #[test]
    fn hosted_gizlets_install_and_are_replaced_under_their_key() {
        use crate::apps::tests::{manifest, package, temp};
        let dir = temp("store-hosted");
        let library = Library::new(dir.join("prefix"));
        let store = Store::with_api(&library, "http://127.0.0.1:9");
        let (id, key, repository_id) = ("dev.example.hello", "gizlet.io/idy/rocket-snail", 1_000_000_000_042);
        let pkg = package(&dir, &manifest(id, &apps::device_target()), &[]);
        let sha256 = sha256_hex(&fs::read(&pkg).unwrap());
        let source = |repo, repository_id| LocalSource { repo, repository_id, version: "0.1.0", sha256: &sha256, channel: Channel::Dev };
        store.install_local(&library, &pkg, id, Kind::App, Some(source(key, repository_id))).unwrap();
        let written: serde_json::Value = serde_json::from_slice(&fs::read(dir.join("prefix/device/store/origins.json")).unwrap()).unwrap();
        assert_eq!(written[id]["repo"], key);
        assert_eq!(written[id]["repository_id"], repository_id);
        assert_eq!(written[id]["channel"], "dev");
        let saves = library.saves(id);
        fs::create_dir_all(&saves).unwrap();
        fs::write(saves.join("slot1"), b"level 9").unwrap();
        // The GitHub repository with the same owner and name replaces it.
        store.install_local(&library, &pkg, id, Kind::App, Some(source("github.com/idy/rocket-snail", 7))).unwrap();
        let origin = store.origin(id).unwrap();
        assert_eq!((origin.repo.as_str(), origin.repository_id, origin.channel), ("github.com/idy/rocket-snail", Some(7), Channel::Dev));
        // So does a new repository at the same path, and the hosted gizlet again.
        store.install_local(&library, &pkg, id, Kind::App, Some(source("github.com/idy/rocket-snail", 8))).unwrap();
        assert_eq!(store.origin(id).unwrap().repository_id, Some(8));
        store.install_local(&library, &pkg, id, Kind::App, Some(source(key, repository_id))).unwrap();
        assert_eq!(store.origin(id).map(|o| (o.repo, o.repository_id)), Some((key.to_string(), Some(repository_id))));
        assert_eq!(fs::read(saves.join("slot1")).unwrap(), b"level 9");
        let _ = fs::remove_dir_all(&dir);
    }

    /// A package a desktop Launcher sends over Wi-Fi with its Store origin replaces what is installed
    /// with its ID, from a file or another repository, and its record replaces theirs.
    #[test]
    fn files_with_an_origin_replace_and_record_it() {
        use crate::apps::tests::{manifest, package, temp};
        let dir = temp("store-file-origin");
        let library = Library::new(dir.join("prefix"));
        let store = Store::with_api(&library, "http://127.0.0.1:9");
        let id = "dev.example.hello";
        let pkg = package(&dir, &manifest(id, &apps::device_target()), &[]);
        let sha256 = sha256_hex(&fs::read(&pkg).unwrap());
        let version = apps::package_manifest(&pkg).unwrap().version;
        // From a file first: no record.
        store.install_file(&library, &pkg).unwrap();
        assert!(store.origin(id).is_none());
        // What an install cut short left goes with the next one.
        let downloads = dir.join("prefix/device/store/downloads");
        fs::create_dir_all(&downloads).unwrap();
        fs::write(downloads.join(format!("wifi-{}.gzl", "e".repeat(64))), b"left by a power loss").unwrap();
        let theirs = FileOrigin { repo: "github.com/them/hello".into(), repository_id: Some(7), version: version.clone(), sha256: sha256.to_uppercase(), ..FileOrigin::default() };
        store.install_file_from(&library, &pkg, &theirs).unwrap();
        let origin = store.origin(id).unwrap();
        assert_eq!((origin.repo.as_str(), origin.repository_id, origin.channel), ("github.com/them/hello", Some(7), Channel::Stable));
        assert_eq!((origin.tag, origin.sha256), (format!("v{version}"), sha256.clone()));
        // Another repository's release, on dev, replaces it and its record.
        let mine = FileOrigin {
            repo: "gizlet.io/me/hello".into(), category: Some("games".into()), platform: Some("portmaster".into()), tags: Some(vec!["arcade".into()]), repository_id: Some(1_000_000_000_001), version: version.clone(),
            tag: Some(format!("v{version}")), sha256: sha256.clone(), channel: Some("dev".into()), assets: None,
        };
        store.install_file_from(&library, &pkg, &mine).unwrap();
        let origin = store.origin(id).unwrap();
        assert_eq!((origin.repo.as_str(), origin.repository_id, origin.channel, origin.category.as_deref(), origin.platform.as_deref()), ("gizlet.io/me/hello", Some(1_000_000_000_001), Channel::Dev, Some("games"), Some("portmaster")));
        assert_eq!(origin.tags.as_deref(), Some(&["arcade".to_string()][..]));
        // What does not describe the package changes nothing.
        for bad in [
            FileOrigin { version: "9.9.9".into(), ..mine.clone() },
            FileOrigin { repo: "example.com/a/b".into(), ..mine.clone() },
            FileOrigin { sha256: "00".into(), ..mine.clone() },
            FileOrigin { channel: Some("nightly".into()), ..mine.clone() },
            FileOrigin { sha256: "0".repeat(64), ..mine.clone() },
        ] {
            store.install_file_from(&library, &pkg, &bad).unwrap_err();
        }
        assert_eq!(store.origin(id).unwrap().repo, "gizlet.io/me/hello");
        // The checked copy it installs from goes, installed or not; the file sent stays where it was.
        let left: Vec<_> = fs::read_dir(dir.join("prefix/device/store/downloads")).unwrap().flatten().map(|e| e.file_name()).collect();
        assert!(left.is_empty(), "{left:?}");
        assert!(pkg.is_file());
        // A file without one takes the record away again.
        store.install_file(&library, &pkg).unwrap();
        assert!(store.origin(id).is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn featured_cache_reads_featured_list_json_and_falls_back_to_legacy_caches() {
        let dir = crate::apps::tests::temp("store-site");
        let library = Library::new(dir.clone());
        let store = Store::new(&library);
        assert_eq!(store.featured_list_path(), dir.join("device/store/featured-list.json"));
        fs::create_dir_all(dir.join("device/store")).unwrap();

        // 1. Pre-v0.12.2 legacy `featured.json` (`Featured` struct) fallback.
        fs::write(
            store.legacy_featured_path(),
            serde_json::json!({
                "hero": [{ "repo": "github.com/gizlet/a", "id": "dev.a", "name": "A", "fame": 100 }],
                "sections": [{ "id": "staff-picks", "title": "Picks", "gizlets": [
                    { "repo": "github.com/gizlet/b", "id": "dev.b", "name": "B", "fame": 200 }
                ]}]
            })
            .to_string(),
        )
        .unwrap();
        let from_legacy = store.featured_saved().unwrap();
        assert_eq!(
            from_legacy.iter().map(|g| g.repo.as_str()).collect::<Vec<_>>(),
            ["github.com/gizlet/b", "github.com/gizlet/a"]
        );

        // 2. v0.12.2–v0.12.4 offline migration fallback (`awesome.json`) takes precedence over `featured.json`.
        fs::write(
            store.legacy_awesome_path(),
            serde_json::json!([
                { "repo": "github.com/gizlet/c", "id": "dev.c", "name": "C", "fame": 300 }
            ])
            .to_string(),
        )
        .unwrap();
        let from_awesome = store.featured_saved().unwrap();
        assert_eq!(
            from_awesome.iter().map(|g| g.repo.as_str()).collect::<Vec<_>>(),
            ["github.com/gizlet/c"]
        );

        // Corrupt `featured-list.json` falls back to `awesome.json`.
        fs::write(store.featured_list_path(), "not-json").unwrap();
        let from_corrupt_fallback = store.featured_saved().unwrap();
        assert_eq!(
            from_corrupt_fallback.iter().map(|g| g.repo.as_str()).collect::<Vec<_>>(),
            ["github.com/gizlet/c"]
        );

        // 3. Current `featured-list.json` takes precedence over both legacy caches.
        fs::write(
            store.featured_list_path(),
            serde_json::json!([
                { "repo": "github.com/gizlet/d", "id": "dev.d", "name": "D", "fame": 400 }
            ])
            .to_string(),
        )
        .unwrap();
        let from_current = store.featured_saved().unwrap();
        assert_eq!(
            from_current.iter().map(|g| g.repo.as_str()).collect::<Vec<_>>(),
            ["github.com/gizlet/d"]
        );

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn cancellation_and_install_commit_are_mutually_exclusive() {
        let cancelled = DownloadControl::default();
        cancelled.cancel();
        assert_eq!(cancelled.begin_install(), Err(Error::Cancelled));

        let installing = DownloadControl::default();
        installing.begin_install().unwrap();
        installing.cancel();
        assert!(!installing.cancelled());
        assert!(!installing.can_cancel());
    }

    #[test]
    fn can_cancel_while_another_store_process_holds_the_lock() {
        let dir = crate::apps::tests::temp("store-lock-cancel");
        let library = Library::new(dir.clone());
        let store = Store::with_api(&library, "https://gizlet.io/api");
        let held = store.lock(&library).unwrap();
        let control = DownloadControl::default();
        let waiting = store.with_control(control.clone());
        let (send, receive) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            send.send(waiting.lock(&library).map(|_| ())).unwrap();
        });
        assert!(matches!(receive.recv_timeout(Duration::from_millis(200)), Err(std::sync::mpsc::RecvTimeoutError::Timeout)));
        control.cancel();
        let result = receive.recv_timeout(Duration::from_secs(2));
        drop(held);
        worker.join().unwrap();
        assert_eq!(result.unwrap(), Err(Error::Cancelled));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn picks_localized_names() {
        let names = BTreeMap::from([("zh-CN".to_string(), "吃吃吃".to_string())]);
        assert_eq!(localized(&names, "zh-CN"), Some("吃吃吃"));
        assert_eq!(localized(&names, "zh-TW"), Some("吃吃吃"));
        assert_eq!(localized(&names, "en"), None);
    }

    #[test]
    fn reads_api_summaries() {
        let s: Summary = serde_json::from_str(r##"{"repo":"github.com/a/b","id":"dev.a.b","name":"B","names":{"zh-CN":"乙"},"description":null,"kind":"app","category":"game","color":"#c8553d","device_icon_url":"https://gizlet.io/assets/x/~device/icon.png","rating":{"average":4.5,"count":2},"visibility":"unlisted","extra":1}"##).unwrap();
        assert_eq!(s.name_for("zh-CN"), "乙");
        assert_eq!(s.rgb(), Some([0xc8, 0x55, 0x3d]));
        assert!(s.is_unlisted());
        assert!(!s.is_service());
        assert!(s.declared_permissions().is_empty());
    }

    #[test]
    fn a_summary_lists_the_permissions_an_app_declares() {
        use crate::permissions::Permission;
        let summary = |kind: &str| -> Summary {
            serde_json::from_value(serde_json::json!({
                "repo": "github.com/a/b", "id": "dev.a.b", "name": "B", "kind": kind,
                "permissions": ["status.read", "apps.read", "future.thing", "apps.read"],
            }))
            .unwrap()
        };
        // Known ones once, in a fixed order; one this launcher does not know is left out.
        assert_eq!(summary("app").declared_permissions(), [Permission::AppsRead, Permission::StatusRead]);
        assert!(summary("service").declared_permissions().is_empty());
        // Kept as the store sent them, for the cache.
        assert_eq!(serde_json::to_value(summary("app")).unwrap()["permissions"].as_array().unwrap().len(), 4);
    }

    #[test]
    fn prunes_the_least_recently_used() {
        let dir = std::env::temp_dir().join(format!("gizlet-store-prune-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        for (i, name) in ["old.png", "mid.png", "new.png"].iter().enumerate() {
            let path = dir.join(name);
            fs::write(&path, vec![0u8; 100]).unwrap();
            File::options().write(true).open(&path).unwrap().set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(1000 + i as u64)).unwrap();
        }
        prune(&dir, 200);
        assert!(!dir.join("old.png").exists());
        assert!(dir.join("mid.png").exists() && dir.join("new.png").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_install_cut_short_is_recorded_or_dropped() {
        use crate::apps::tests::{manifest, package, temp};
        let dir = temp("store-pending");
        let library = Library::new(dir.join("prefix"));
        let store = Store::with_api(&library, "http://127.0.0.1:9");
        let id = "dev.example.hello";
        let origin = |version: &str| Origin { repo: "github.com/a/b".into(), category: None, repository_id: Some(7), version: version.into(), tag: format!("v{version}"), sha256: "0".repeat(64), ..Origin::default() };
        let journal = |origin: Option<Origin>| {
            let before = install_stamp(&library, id);
            write_atomic(&store.pending_path(), &serde_json::to_vec(&Pending { id: id.into(), origin, before, runtime: false }).unwrap()).unwrap();
        };
        let pkg = package(&dir, &manifest(id, &apps::device_target()), &[]);
        // Cut short before the package was committed: nothing is recorded.
        journal(Some(origin("0.1.0")));
        drop(store.lock(&library).unwrap());
        assert!(store.origins().is_empty());
        assert!(!store.pending_path().exists());
        // Cut short after: the origin is recorded.
        journal(Some(origin("0.1.0")));
        library.install(&pkg).unwrap();
        drop(store.lock(&library).unwrap());
        assert_eq!(store.origin(id), Some(origin("0.1.0")));
        assert!(!store.pending_path().exists());
        // An update that never landed leaves the recorded origin.
        journal(Some(origin("0.2.0")));
        drop(store.lock(&library).unwrap());
        assert_eq!(store.origin(id), Some(origin("0.1.0")));
        // A file installed over it, cut short after it landed: the Store no longer updates it.
        journal(None);
        std::thread::sleep(Duration::from_millis(20));
        library.install(&pkg).unwrap();
        drop(store.lock(&library).unwrap());
        assert_eq!(store.origin(id), None);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn origins_survive_and_guard_updates() {
        let prefix = std::env::temp_dir().join(format!("gizlet-store-origin-{}", std::process::id()));
        let _ = fs::remove_dir_all(&prefix);
        let library = Library::new(prefix.clone());
        let store = Store::with_api(&library, "http://127.0.0.1:9");
        let origin = Origin { repo: "github.com/a/b".into(), category: None, repository_id: Some(42), version: "1.0.0".into(), tag: "v1.0.0".into(), sha256: "0".repeat(64), ..Origin::default() };
        store.set_origin("dev.a.b", Some(origin.clone())).unwrap();
        assert_eq!(Store::with_api(&library, "https://gizlet.io/api").origin("dev.a.b"), Some(origin));
        store.set_origin("dev.a.b", None).unwrap();
        assert!(store.origins().is_empty());
        let _ = fs::remove_dir_all(&prefix);
    }

    #[test]
    fn compares_versions_as_the_store_does() {
        use std::cmp::Ordering;
        // gizlet.io's own cases (tests/unit/schema.test.ts and channels.test.ts).
        let ordered = [
            "0.9.9", "1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11",
            "1.0.0-rc.1", "1.0.0-rc.2", "1.0.0-rc.10", "1.0.0", "1.0.1", "1.2.0", "1.10.0",
        ];
        for (i, a) in ordered.iter().enumerate() {
            for (j, b) in ordered.iter().enumerate() {
                assert_eq!(compare_versions(a, b), i.cmp(&j), "{a} vs {b}");
            }
        }
        assert_eq!(compare_versions("v1.2.3", "1.2.3"), Ordering::Equal);
        assert_eq!(compare_versions("1.2.3+build.5", "1.2.3+build.9"), Ordering::Equal);
        assert_eq!(compare_versions("1.2", "1.2.0"), Ordering::Equal);
        assert_eq!(compare_versions("1.0.0-rc-2", "1.0.0-rc-10"), Ordering::Greater);
        assert_eq!(compare_versions("1.0.0-x-y.1", "1.0.0-x-y"), Ordering::Greater);
        assert_eq!(compare_versions("0.4.1", "0.4.1-dev.20"), Ordering::Greater);
        assert_eq!(compare_versions("0.4.2-dev.17", "0.4.1"), Ordering::Greater);
        assert_eq!(compare_versions("0.4.2-dev.17", "0.4.2-dev.9"), Ordering::Greater);
        // Any number of parts: an upstream version plus a packaging revision.
        assert_eq!(compare_versions("1.20.4.4", "1.20.4.10"), Ordering::Less);
        assert_eq!(compare_versions("1.22.2.5", "1.22.2"), Ordering::Greater);
    }

    #[test]
    fn a_prerelease_part_makes_a_development_release() {
        assert_eq!(Channel::of("0.2.3-dev.41"), Channel::Dev);
        assert_eq!(Channel::of("v1.0.0-rc.1+build.2"), Channel::Dev);
        assert_eq!(Channel::of("1.0.0+build-7"), Channel::Stable);
        assert_eq!(Channel::of("1.20.4.4"), Channel::Stable);
        assert_eq!(Channel::parse("dev"), Some(Channel::Dev));
        assert_eq!(Channel::parse("beta"), None);
    }

    #[test]
    fn keeps_dev_notice_follows_store_stable_channel_not_version_string() {
        let dev_only = Channels {
            stable: None,
            dev: Some(ChannelRelease { version: "0.2.4-dev.53".into(), tag: "v0.2.4-dev.53".into(), published_at: None }),
        };
        let promoted_dev = Channels {
            stable: Some(ChannelRelease { version: "0.2.4-dev.53".into(), tag: "v0.2.4-dev.53".into(), published_at: None }),
            dev: None,
        };
        assert!(keeps_dev_notice(Channel::Stable, Some(&dev_only)));
        assert!(!keeps_dev_notice(Channel::Dev, Some(&dev_only)));
        assert!(!keeps_dev_notice(Channel::Stable, Some(&promoted_dev)));
        assert!(!keeps_dev_notice(Channel::Stable, None));
    }

    #[test]
    fn origins_carry_the_channel_and_what_a_newer_launcher_wrote() {
        let dir = crate::apps::tests::temp("store-origin-channel");
        let library = Library::new(dir.clone());
        let store = Store::with_api(&library, "http://127.0.0.1:9");
        fs::create_dir_all(dir.join("device/store")).unwrap();
        // From before channels: stable. Then dev, a channel this launcher does not know (stable),
        // and a field it does not know, which stays when it writes the file again.
        fs::write(dir.join("device/store/origins.json"), r#"{
            "dev.a.old": {"repo": "github.com/a/old", "category": "game", "version": "1.0.0", "tag": "v1.0.0", "sha256": "00"},
            "dev.a.dev": {"repo": "github.com/a/dev", "category": null, "repository_id": 3, "version": "0.2.3-dev.41", "tag": "v0.2.3-dev.41", "sha256": "11", "channel": "dev"},
            "dev.a.new": {"repo": "github.com/a/new", "category": null, "version": "2.0.0", "tag": "v2.0.0", "sha256": "22", "channel": "beta", "pinned": {"until": "3.0.0"}}
        }"#).unwrap();
        let origins = store.origins();
        assert_eq!(origins.len(), 3, "one entry a newer launcher wrote does not lose the others");
        assert_eq!(origins["dev.a.old"].channel, Channel::Stable);
        assert_eq!(origins["dev.a.dev"].channel, Channel::Dev);
        assert_eq!(origins["dev.a.new"].channel, Channel::Stable);
        assert_eq!(store.channel("dev.a.dev"), Channel::Dev);
        assert_eq!(store.channel("dev.a.missing"), Channel::Stable);
        store.set_origin("dev.a.old", origins.get("dev.a.old").cloned()).unwrap();
        let written: serde_json::Value = serde_json::from_slice(&fs::read(dir.join("device/store/origins.json")).unwrap()).unwrap();
        assert_eq!(written["dev.a.new"]["pinned"]["until"], "3.0.0");
        assert_eq!(written["dev.a.dev"]["channel"], "dev");
        assert_eq!(written["dev.a.old"]["channel"], "stable");
        let _ = fs::remove_dir_all(&dir);
    }

    /// The launchers released before channels read origins.json with this struct (gizlet/os
    /// v0.4.58): serde ignores the fields they do not know, so a file this launcher writes,
    /// with each gizlet's channel, still reads there, and they update from stable as before.
    #[test]
    fn launchers_from_before_channels_read_the_origins_this_one_writes() {
        #[derive(Deserialize)]
        #[allow(dead_code)]
        struct OriginBeforeChannels {
            repo: String,
            category: Option<String>,
            #[serde(default)]
            repository_id: Option<u64>,
            version: String,
            tag: String,
            sha256: String,
        }
        let origin = |channel| Origin {
            repo: "github.com/a/b".into(),
            category: Some("game".into()),
            platform: Some("native".into()),
            tags: Some(vec!["action".into()]),
            repository_id: Some(42),
            version: "0.2.3-dev.41".into(),
            tag: "v0.2.3-dev.41".into(),
            sha256: "0".repeat(64),
            channel,
            assets: None,
            other: BTreeMap::new(),
        };
        let written = serde_json::to_vec_pretty(&BTreeMap::from([("dev.a.b", origin(Channel::Dev)), ("dev.a.c", origin(Channel::Stable))])).unwrap();
        assert!(String::from_utf8_lossy(&written).contains(r#""channel": "dev""#));
        let old: BTreeMap<String, OriginBeforeChannels> = serde_json::from_slice(&written).unwrap();
        assert_eq!(old.len(), 2);
        assert_eq!((old["dev.a.b"].repo.as_str(), old["dev.a.b"].repository_id, old["dev.a.b"].version.as_str()), ("github.com/a/b", Some(42), "0.2.3-dev.41"));
    }

    #[test]
    fn updates_say_when_they_go_back_to_stable() {
        let status = |installed: &str, version: &str, downgrade: bool| -> UpdateStatus {
            serde_json::from_value(serde_json::json!({ "repo": "github.com/a/b", "repository_id": 1, "id": "dev.a.b", "installed": installed,
                "status": "update", "version": version, "tag": format!("v{version}"), "downgrade": downgrade, "channel": "stable" })).unwrap()
        };
        assert!(status("0.3.0-dev.2", "0.2.2", true).is_downgrade());
        // Servers that do not say: by the versions.
        assert!(status("0.3.0-dev.2", "0.2.2", false).is_downgrade());
        assert!(!status("0.3.0-dev.2", "0.3.0", false).is_downgrade());
        assert_eq!(status("0.3.0-dev.2", "0.3.0", false).channel, Some(Channel::Stable));
        // Before 2.5 there is neither field.
        let old: UpdateStatus = serde_json::from_str(r#"{"repo":"github.com/a/b","repository_id":1,"id":"dev.a.b","installed":"1.0.0","status":"current"}"#).unwrap();
        assert!(!old.downgrade && old.channel.is_none());
    }

    #[test]
    fn updates_name_the_lowest_version_that_runs_without_root() {
        let parse = |json: &str| -> Vec<UpdateStatus> {
            #[derive(Deserialize)]
            struct Answer {
                gizlets: Vec<UpdateStatus>,
            }
            serde_json::from_str::<Answer>(json).unwrap().gizlets
        };
        let statuses = parse(r#"{"gizlets": [
            {"repo": "github.com/gizlet/retroarch", "repository_id": 1, "id": "io.gizlet.retroarch", "installed": "1.19.0", "status": "update",
             "version": "1.20.0", "tag": "v1.20.0", "min_unprivileged": "1.20.0"},
            {"repo": "github.com/gizlet/overeaten", "repository_id": 2, "id": "io.gizlet.overeaten", "installed": "0.3.1", "status": "current"},
            {"repo": "github.com/gizlet/ppsspp", "repository_id": 3, "id": "io.gizlet.ppsspp", "installed": "1.18.0", "status": "current",
             "min_unprivileged": null},
            {"repo": "github.com/gizlet/browser", "repository_id": 4, "id": "io.gizlet.browser", "installed": "0.5.0", "status": "current",
             "min_unprivileged": " "}
        ]}"#);
        assert_eq!(statuses[0].min_unprivileged.as_deref(), Some("1.20.0"));
        assert!(statuses[0].needs_update());
        // Without the field, as from servers that do not know, or null or blank: nothing needs it.
        assert!(statuses[1..].iter().all(|s| !s.needs_update()));
        assert_eq!(statuses[1].min_unprivileged, None);
        let minimums = minimums_of(&statuses);
        assert_eq!(minimums.len(), 1);
        assert_eq!(minimums["io.gizlet.retroarch"], Minimum { repo: "github.com/gizlet/retroarch".into(), version: "1.20.0".into() });
        // Written back as it came, for the job service; left out when there is none.
        let written = serde_json::to_value(&statuses[0]).unwrap();
        assert_eq!(written["min_unprivileged"], "1.20.0");
        assert!(serde_json::to_value(&statuses[1]).unwrap().get("min_unprivileged").is_none());
    }

    #[test]
    fn a_gizlet_below_its_minimum_needs_an_update() {
        // Below, equal and above, as the Store's compareVersions orders them.
        assert!(needs_update("1.19.0", Some("1.20.0")));
        assert!(!needs_update("1.20.0", Some("1.20.0")));
        assert!(!needs_update("1.21.3", Some("1.20.0")));
        assert!(!needs_update("v1.20", Some("1.20.0")), "a leading v and missing parts compare as equal");
        // A development release of the minimum is still below it; one of a later version is not.
        assert!(needs_update("1.20.0-dev.5", Some("1.20.0")));
        assert!(!needs_update("1.20.1-dev.1", Some("1.20.0")));
        assert!(needs_update("1.20.4.4", Some("1.20.4.10")));
        // Nothing named, or nothing in it: nothing needs an update.
        assert!(!needs_update("0.0.1", None));
        assert!(!needs_update("0.0.1", Some("")));
    }

    #[test]
    fn an_update_for_the_channel_followed_before_a_switch_is_refused_under_the_lock() {
        use crate::apps::tests::{manifest, package, temp};
        let dir = temp("store-channel-race");
        let library = Library::new(dir.join("prefix"));
        let store = Store::with_api(&library, "http://127.0.0.1:9");
        let id = "dev.example.hello";
        library.install(&package(&dir, &manifest(id, &apps::device_target()), &[])).unwrap();
        let origin = Origin { repo: "github.com/a/b".into(), repository_id: Some(7), version: "0.1.0".into(), tag: "v0.1.0".into(), sha256: "0".repeat(64), channel: Channel::Dev, ..Origin::default() };
        store.set_origin(id, Some(origin)).unwrap();
        // Found on stable, then the gizlet was switched to dev before the update took the lock.
        let source = Source { repo: "github.com/a/b", category: None, platform: None, tags: None, repository_id: Some(7), id, kind: Kind::App, replaces: Some("0.1.0"), version: "0.2.0", tag: "v0.2.0", channel: Channel::Stable, runtimes: &[] };
        let package = Package { file: "x.gzl".into(), target: apps::device_target(), tier: "lite".into(), size: Some(1), sha256: Some("1".repeat(64)), url: Some("http://127.0.0.1:9/x.gzl".into()), assets: None };
        let error = store.install_package(&library, source, &package, &mut |_| {}).unwrap_err();
        assert!(error.to_string().contains("now follows the dev channel"), "{error}");
        assert_eq!(store.channel(id), Channel::Dev);
        let _ = fs::remove_dir_all(&dir);
    }

    /// An update found for the copy one repository installed never replaces a copy another install put
    /// in its place before the update took the lock, even one with the same version and channel.
    #[test]
    fn an_update_for_a_copy_since_replaced_from_elsewhere_is_refused_under_the_lock() {
        use crate::apps::tests::{manifest, package, temp};
        let dir = temp("store-replaced-race");
        let library = Library::new(dir.join("prefix"));
        let store = Store::with_api(&library, "http://127.0.0.1:9");
        let id = "dev.example.hello";
        library.install(&package(&dir, &manifest(id, &apps::device_target()), &[])).unwrap();
        let package = Package { file: "x.gzl".into(), target: apps::device_target(), tier: "lite".into(), size: Some(1), sha256: Some("1".repeat(64)), url: Some("http://127.0.0.1:9/x.gzl".into()), assets: None };
        let update = Source { repo: "github.com/a/b", category: None, platform: None, tags: None, repository_id: Some(7), id, kind: Kind::App, replaces: Some("0.1.0"), version: "0.2.0", tag: "v0.2.0", channel: Channel::Stable, runtimes: &[] };
        let origin = |repo: &str, repository_id| Origin { repo: repo.into(), repository_id, version: "0.1.0".into(), tag: "v0.1.0".into(), sha256: "0".repeat(64), ..Origin::default() };
        // Another repository's copy, a new repository at the same path, and a file each took its place.
        for replaced in [Some(origin("github.com/c/d", Some(9))), Some(origin("github.com/a/b", Some(8))), None] {
            store.set_origin(id, replaced.clone()).unwrap();
            let error = store.install_package(&library, update, &package, &mut |_| {}).unwrap_err();
            assert!(error.to_string().contains("changed while waiting to update"), "{error}");
            assert_eq!(store.origin(id), replaced);
        }
        // Still the copy it was found for, its repository named in another case: it goes on to download.
        store.set_origin(id, Some(origin("github.com/A/B", Some(7)))).unwrap();
        let error = store.install_package(&library, update, &package, &mut |_| {}).unwrap_err();
        assert!(!error.to_string().contains("changed while waiting"), "{error}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lists_ask_for_development_releases_and_hosted_gizlets_too() {
        let query = Store::query("aarch64-unknown-linux-gnu");
        assert!(query.split('&').any(|kv| kv == "channel=dev"), "{query}");
        assert!(query.split('&').any(|kv| kv == "hosted=1"), "{query}");
        assert_eq!(Channel::Stable.query(), "");
        let channels: Channels = serde_json::from_str(r#"{"stable": null, "dev": {"version": "0.1.0-dev.12", "tag": "v0.1.0-dev.12", "published_at": "2026-12-05T00:00:00Z"}}"#).unwrap();
        assert!(channels.dev_only());
        assert_eq!(channels.version(Channel::Stable), None);
        assert_eq!(channels.version(Channel::Dev), Some("0.1.0-dev.12"));
        let both = Channels { stable: Some(ChannelRelease { version: "0.2.2".into(), ..Default::default() }), dev: None };
        assert_eq!(both.version(Channel::Dev), Some("0.2.2"), "dev installs the stable release while it is the newest");
    }

    #[test]
    fn a_page_names_its_developer_and_where_to_follow_them() {
        let d: Detail = serde_json::from_str(r##"{
            "repo": "github.com/o/b", "id": "dev.o.b", "name": "B", "description": null, "kind": "app", "category": "game",
            "color": null, "license": null, "device_icon_url": null, "device_cover_url": null, "version": "1.0.0", "updated_at": null,
            "likes": 12, "comments": 3, "share_url": "https://gizlet.io/github.com/o/b", "visibility": "published",
            "owner": "o", "links": { "discord": "https://discord.gg/b", "website": "https://b.example/" },
            "developer": { "login": "o", "name": "O Games", "bio": "Small games.", "kind": "organization", "followers": 7,
                "github_url": "https://github.com/o", "page_url": "https://gizlet.io/github.com/o", "avatar_url": "https://gizlet.io/assets/developers/github.com/o/0123456789abcdef.png",
                "links": [{ "kind": "website", "name": "Website", "url": "https://www.b.example", "shown": "b.example" }, { "kind": "x", "name": "X", "url": "https://x.com/o", "shown": "x.com/o" }] }
        }"##).unwrap();
        assert_eq!((d.summary.likes, d.summary.comments), (12, 3));
        assert!(d.summary.is_unlisted());
        let dev = d.developer.as_ref().unwrap();
        assert_eq!(dev.display_name(), "O Games");
        let links = d.follow_links();
        let kinds: Vec<&str> = links.iter().map(|l| l.kind.as_str()).collect();
        // Its page first, then GitHub, its own links in the store's order, then the developer's
        // that it does not repeat (www. and a trailing slash are the same site).
        assert_eq!(kinds, ["community", "github", "website", "discord", "x"]);
        assert_eq!(links[0].url, "https://gizlet.io/github.com/o/b");
        assert_eq!(links[2].shown, "b.example");

        // Hosts are compared without case, paths with it: /Game and /game can be different pages.
        let mut cased = d.clone();
        cased.links = BTreeMap::from([("website".into(), "https://WWW.Example.com/Game".into())]);
        cased.developer.as_mut().unwrap().links = vec![
            Link { kind: "website".into(), url: "https://example.com/Game/".into(), ..Default::default() },
            Link { kind: "itch".into(), url: "https://example.com/game".into(), ..Default::default() },
        ];
        let urls: Vec<String> = cased.follow_links().into_iter().map(|l| l.url).collect();
        assert_eq!(urls[2..], ["https://WWW.Example.com/Game".to_string(), "https://example.com/game".to_string()]);

        // A hosted gizlet's developer may have no GitHub profile: the page parses, without a GitHub link.
        let hosted: Detail = serde_json::from_str(r##"{
            "repo": "gizlet.io/idy/rocket-snail", "id": "io.gizlet.rocket-snail", "name": "Rocket Snail", "description": null, "category": "game",
            "color": null, "license": null, "device_icon_url": null, "device_cover_url": null, "version": "0.2.0-dev.9", "updated_at": null,
            "share_url": "https://gizlet.io/idy/rocket-snail", "owner": "idy", "github_url": null,
            "developer": { "login": "idy", "name": "Idy", "github_url": null, "page_url": "https://gizlet.io/@idy" }
        }"##).unwrap();
        assert_eq!(hosted.developer.as_ref().unwrap().github_url, "");
        let links = hosted.follow_links();
        assert_eq!(links.iter().map(|l| l.kind.as_str()).collect::<Vec<_>>(), ["community"]);
        assert_eq!(links[0].url, "https://gizlet.io/idy/rocket-snail");
        let missing: Developer = serde_json::from_str(r#"{"login": "idy"}"#).unwrap();
        assert_eq!(missing.github_url, "");

        // A server from before developers: the page still parses, and offers what it has.
        let old: Detail = serde_json::from_str(r##"{"repo": "github.com/o/c", "id": "dev.o.c", "name": "C", "description": null, "category": null,
            "color": null, "license": null, "device_icon_url": null, "device_cover_url": null, "version": null, "updated_at": null}"##).unwrap();
        assert!(old.developer.is_none());
        assert!(old.follow_links().is_empty());
    }

    #[test]
    fn first_download_in_process_prunes_persistent_cache_then_throttles() {
        // Its own folder: prunes_the_least_recently_used runs beside it.
        let dir = std::env::temp_dir().join(format!("gizlet-store-prune-first-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("a.png"), vec![0u8; 64]).unwrap();
        fs::write(dir.join("b.png"), vec![0u8; 64]).unwrap();

        let counter = AtomicU64::new(PRUNE_EVERY_BYTES);
        assert!(maybe_prune(&counter, &dir, 16, 64), "first small download must still enforce CACHE_LIMIT across restarts");
        let remaining: Vec<_> = fs::read_dir(&dir).unwrap().flatten().collect();
        assert_eq!(remaining.len(), 1, "cache trimmed down to limit on first download");

        assert!(!maybe_prune(&counter, &dir, 16, 64), "subsequent small downloads in same process skip prune");
        assert!(maybe_prune(&counter, &dir, PRUNE_EVERY_BYTES, 64), "crossing threshold triggers prune again");

        let _ = fs::remove_dir_all(&dir);
    }

    fn test_gzl(files: &[(&str, &[u8], u32)]) -> Vec<u8> {
        let mut all = files.to_vec();
        let sums: String = all.iter().map(|(n, d, _)| format!("{}  {n}\n", sha256_hex(d))).collect();
        all.push(("CHECKSUMS", sums.as_bytes(), 0o100644));
        crate::apps::tests::zip(&all)
    }

    #[test]
    fn offer_and_update_status_parse_runtimes_and_platform_and_local_sharing_gcs() {
        use crate::apps::tests::temp;

        // Parse Offer with `runtimes` array and UpdateStatus with `platform` & `runtimes`.
        let offer: Offer = serde_json::from_str(r#"{
            "repo": "github.com/gizlet/game", "repository_id": 10, "id": "dev.example.game",
            "name": "Game", "kind": "app", "category": "game", "version": "1.0.0", "tag": "v1.0.0",
            "package": { "file": "game.gzl", "target": "aarch64-unknown-linux-gnu", "tier": "lite", "size": 100, "sha256": null, "url": null },
            "runtimes": [{
                "repo": "github.com/gizlet/runner-frt", "id": "io.gizlet.runner-frt",
                "version": "1.0.0", "tag": "v1.0.0",
                "url": "https://gizlet.io/assets/rt.gzl", "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "size": 200
            }]
        }"#).unwrap();
        assert_eq!(offer.runtimes.len(), 1);
        assert_eq!(offer.runtimes[0].id, "io.gizlet.runner-frt");

        let status: UpdateStatus = serde_json::from_str(r#"{
            "repo": "github.com/gizlet/game", "repository_id": 10, "id": "dev.example.game",
            "installed": "0.9.0", "status": "update", "version": "1.0.0", "tag": "v1.0.0",
            "platform": "portmaster",
            "runtimes": [{
                "repo": "github.com/gizlet/runtime-frt", "id": "io.gizlet.runtime-frt",
                "version": "1.0.0", "tag": "v1.0.0", "url": "https://gizlet.io/assets/e.gzl",
                "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "size": 300
            }]
        }"#).unwrap();
        assert_eq!(status.platform.as_deref(), Some("portmaster"));
        assert_eq!(status.runtimes.len(), 1);

        // Local installs referencing pre-installed runtimes succeed offline and GC on last uninstall.
        let dir = temp("store-local-gc");
        let library = Library::new(dir.join("prefix"));
        let store = Store::new(&library);
        let target = apps::device_target();

        let rt_bytes = test_gzl(&[
            ("manifest.json", serde_json::json!({
                "schema": 3, "kind": "runtime", "id": "io.gizlet.runner-local", "name": "Local Runner",
                "version": "1.0.0", "runtime": 1, "target": target, "tier": "lite",
                "entry": "bin/run", "rootfs": "runner.sqfs"
            }).to_string().as_bytes(), 0o100644),
            ("bin/run", b"#!/bin/sh\necho ok\n", 0o100755),
            ("runner.sqfs", b"sqsh", 0o100644),
        ]);
        let rt_file = dir.join("rt.gzl");
        fs::write(&rt_file, &rt_bytes).unwrap();
        store.install_local(&library, &rt_file, "io.gizlet.runner-local", Kind::Runtime, Some(LocalSource {
            repo: "github.com/gizlet/runner-local", repository_id: 9, version: "1.0.0",
            sha256: &sha256_hex(&rt_bytes), channel: Channel::Dev,
        })).unwrap();
        assert_eq!(store.runtime_origin(&library, "io.gizlet.runner-local").unwrap().channel, Channel::Dev);
        let merged_origins = store.all_origins(&library);
        assert_eq!(merged_origins.get("io.gizlet.runner-local").map(|o| o.channel), Some(Channel::Dev));
        assert!(!store.origins().contains_key("io.gizlet.runner-local"), "origins.json stays reserved for apps/services");

        for id in ["dev.example.one", "dev.example.two"] {
            let app_bytes = test_gzl(&[(
                "manifest.json",
                serde_json::json!({
                    "schema": 3, "kind": "app", "id": id, "name": id, "category": "game",
                    "version": "1.0.0", "runtime": 1, "target": target, "tier": "lite",
                    "runner": "github.com/gizlet/runner-local", "entry": "game.pck", "payload": "game.sqfs"
                }).to_string().as_bytes(),
                0o100644,
            ), ("game.sqfs", b"sqsh", 0o100644)]);
            let app_file = dir.join(format!("{id}.gzl"));
            fs::write(&app_file, &app_bytes).unwrap();
            store.install_file(&library, &app_file).unwrap();
        }
        assert!(store.uninstall(&library, "io.gizlet.runner-local").is_err());
        assert_eq!(store.uninstall(&library, "dev.example.one").unwrap(), Kind::App);
        assert_eq!(library.runtimes().len(), 1);
        assert_eq!(store.uninstall(&library, "dev.example.two").unwrap(), Kind::App);
        // Runtimes are retained after uninstalling their last dependent until explicit GC.
        assert_eq!(library.runtimes().len(), 1);
        assert_eq!(library.gc_runtimes(), vec!["io.gizlet.runner-local".to_string()]);
        assert!(library.runtimes().is_empty());

        // Interrupted transaction directories are cleaned under the Store lock.
        let stale_tx = store.dir.join("downloads/tx-999999");
        fs::create_dir_all(&stale_tx).unwrap();
        fs::write(stale_tx.join("leftover.gzl"), b"partial").unwrap();
        store.settle(&library).unwrap();
        assert!(!stale_tx.exists(), "stale tx dir must be removed on settle");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn catalog_page_has_more_tracks_active_target_cursors() {
        let done = CatalogPage { gizlets: Vec::new(), next_cursors: vec![None, Some(String::new())] };
        assert!(!done.has_more());
        let more = CatalogPage { gizlets: Vec::new(), next_cursors: vec![None, Some("48".into())] };
        assert!(more.has_more());
    }

    #[test]
    fn offer_and_update_tags_distinguish_absent_from_empty_and_preserve_on_file_reinstall() {
        use crate::apps::tests::{manifest, package, temp};

        let offer_without_tags: Offer = serde_json::from_str(r#"{
            "repo": "github.com/gizlet/game", "repository_id": 10, "id": "dev.example.game",
            "name": "Game", "kind": "app", "category": "game", "version": "1.0.0", "tag": "v1.0.0",
            "package": { "file": "game.gzl", "target": "aarch64-unknown-linux-gnu", "tier": "lite", "size": 100, "sha256": null, "url": null }
        }"#).unwrap();
        assert_eq!(offer_without_tags.tags, None);

        let offer_with_tags: Offer = serde_json::from_str(r#"{
            "repo": "github.com/gizlet/game", "repository_id": 10, "id": "dev.example.game",
            "name": "Game", "kind": "app", "category": "game", "tags": ["action", "retro"], "version": "1.0.0", "tag": "v1.0.0",
            "package": { "file": "game.gzl", "target": "aarch64-unknown-linux-gnu", "tier": "lite", "size": 100, "sha256": null, "url": null }
        }"#).unwrap();
        assert_eq!(offer_with_tags.tags.as_deref(), Some(&["action".to_string(), "retro".to_string()][..]));

        let update_absent: UpdateStatus = serde_json::from_str(r#"{
            "repo": "github.com/gizlet/game", "repository_id": 10, "id": "dev.example.game",
            "installed": "1.0.0", "status": "current"
        }"#).unwrap();
        assert_eq!(update_absent.tags, None);

        let update_empty: UpdateStatus = serde_json::from_str(r#"{
            "repo": "github.com/gizlet/game", "repository_id": 10, "id": "dev.example.game",
            "installed": "1.0.0", "status": "current", "tags": []
        }"#).unwrap();
        assert_eq!(update_empty.tags, Some(Vec::new()));

        let dir = temp("store-tags-preserve");
        let library = Library::new(dir.join("prefix"));
        let store = Store::with_api(&library, "http://127.0.0.1:9");
        let id = "dev.example.tagged";
        let pkg = package(&dir, &manifest(id, &apps::device_target()), &[]);
        let sha256 = sha256_hex(&fs::read(&pkg).unwrap());
        let version = apps::package_manifest(&pkg).unwrap().version;
        let with_tags = FileOrigin {
            repo: "github.com/gizlet/tagged".into(),
            category: Some("game".into()),
            platform: Some("portmaster".into()),
            tags: Some(vec!["puzzle".into(), "retro".into()]),
            repository_id: Some(7),
            version: version.clone(),
            tag: Some(format!("v{version}")),
            sha256: sha256.clone(),
            channel: Some("stable".into()),
            assets: None,
        };
        store.install_file_from(&library, &pkg, &with_tags).unwrap();
        assert_eq!(store.origin(id).unwrap().platform.as_deref(), Some("portmaster"));
        assert_eq!(store.origin(id).unwrap().tags.as_deref(), Some(&["puzzle".to_string(), "retro".to_string()][..]));

        // Re-sending from a client that omits `tags` and `platform` keeps both for the same repo.
        let without_tags = FileOrigin { platform: None, tags: None, ..with_tags.clone() };
        store.install_file_from(&library, &pkg, &without_tags).unwrap();
        assert_eq!(store.origin(id).unwrap().platform.as_deref(), Some("portmaster"));
        assert_eq!(store.origin(id).unwrap().tags.as_deref(), Some(&["puzzle".to_string(), "retro".to_string()][..]));

        // Explicitly sending an empty tag list clears them to `Some([])` (distinct from `None`).
        let cleared = FileOrigin { tags: Some(Vec::new()), ..with_tags };
        store.install_file_from(&library, &pkg, &cleared).unwrap();
        assert_eq!(store.origin(id).unwrap().tags, Some(Vec::new()));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn split_assets_query_package_total_size_and_origin_compat() {
        let query = Store::query("aarch64-unknown-linux-gnu");
        assert!(query.split('&').any(|kv| kv == "split=2"), "{query}");

        let pkg: Package = serde_json::from_str(r#"{
            "file": "app-1.0.0.gzl",
            "target": "aarch64-unknown-linux-gnu",
            "tier": "lite",
            "size": 1000,
            "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "url": "https://gizlet.io/assets/app.gzl",
            "assets": [
                {
                    "name": "common",
                    "file": "dev.a.b-assets-common.gzla",
                    "mount": "assets",
                    "size": 50000,
                    "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    "url": "https://gizlet.io/assets/common.gzla"
                },
                {
                    "name": "root",
                    "file": "dev.a.b-assets-root.gzla",
                    "size": 2500,
                    "sha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
                    "url": "https://gizlet.io/assets/root.gzla"
                }
            ]
        }"#).unwrap();
        assert_eq!(pkg.total_size(), Some(53_500));
        assert_eq!(pkg.assets.as_ref().unwrap()[1].mount, "");

        let origin = Origin {
            repo: "gizlet.io/alice/sky".into(),
            version: "1.0.0".into(),
            tag: "v1.0.0".into(),
            sha256: "a".repeat(64),
            assets: Some(vec![OriginAsset {
                name: "common".into(),
                mount: "assets".into(),
                sha256: "b".repeat(64),
                size: 50_000,
            }]),
            ..Origin::default()
        };
        let json = serde_json::to_value(&origin).unwrap();
        assert_eq!(json["assets"][0]["name"], "common");
        let back: Origin = serde_json::from_value(json).unwrap();
        assert_eq!(back, origin);

        // Single-package Origin omits `assets` field for clean backward compatibility.
        let single = Origin { repo: "github.com/a/b".into(), version: "1.0.0".into(), tag: "v1.0.0".into(), sha256: "a".repeat(64), ..Origin::default() };
        assert!(serde_json::to_value(&single).unwrap().get("assets").is_none());
    }

    #[test]
    fn meta_cache_roundtrips_and_invalidates_on_api_change() {
        let dir = crate::apps::tests::temp("meta-cache-roundtrip");
        let lib = Library::new(dir.clone());
        let store = Store::with_api(&lib, "https://gizlet.io/api");
        let query = CatalogQuery {
            awesome: Some(true),
            hero: None,
            kind: Some("app".into()),
            category: Some("game".into()),
            platform: Some("gba".into()),
            sort: CatalogSort::Downloads,
            tags: vec!["rpg".into(), "action".into()],
            limit: 24,
        };
        let page = CatalogPage {
            gizlets: vec![serde_json::from_value(serde_json::json!({
                "repo": "github.com/gizlet/test-rpg",
                "id": "io.gizlet.test_rpg",
                "name": "Test RPG",
                "category": "game",
                "platform": "gba"
            })).unwrap()],
            next_cursors: vec![Some("cursor-1".into())],
        };
        assert!(store.load_browse_cache(&query).is_none());
        store.save_browse_cache(&query, &page);
        let loaded = store.load_browse_cache(&query).expect("cached browse page");
        assert_eq!(loaded.gizlets.len(), 1);
        assert_eq!(loaded.gizlets[0].id, "io.gizlet.test_rpg");
        assert_eq!(loaded.next_cursors, vec![Some("cursor-1".into())]);

        // Tag order does not change cache key.
        let mut reordered = query.clone();
        reordered.tags.reverse();
        assert!(store.load_browse_cache(&reordered).is_some());

        // Hero flag produces a distinct cache key from awesome-only queries.
        let mut hero_q = query.clone();
        hero_q.hero = Some(true);
        assert!(store.load_browse_cache(&hero_q).is_none());

        // Switching API origin invalidates cached response cleanly.
        let mirror = Store::with_api(&lib, "https://mirror.example.com/api");
        assert!(mirror.load_browse_cache(&query).is_none());

        // Platform counts & runtime catalogs roundtrip independently per channel.
        let counts = BTreeMap::from([("gba".to_string(), 12usize), ("native".to_string(), 7)]);
        store.save_platform_counts_cache(&counts);
        assert_eq!(store.load_platform_counts_cache(), Some(counts));

        let rt: RuntimeCatalogEntry = serde_json::from_value(serde_json::json!({
            "repo": "github.com/gizlet/rt-gba",
            "id": "io.gizlet.runtime.gba",
            "name": "GBA Runtime",
            "version": "1.0.0",
            "package": {
                "file": "rt.gzl",
                "target": "aarch64-unknown-linux-gnu",
                "tier": "lite",
                "size": 1024,
                "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "url": "https://gizlet.io/rt.gzl"
            }
        })).unwrap();
        store.save_runtimes_cache(Channel::Stable, std::slice::from_ref(&rt));
        assert_eq!(store.load_runtimes_cache(Channel::Stable).unwrap()[0].id, "io.gizlet.runtime.gba");
        assert!(store.load_runtimes_cache(Channel::Dev).is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn meta_cache_prunes_oldest_entries_above_file_limit() {
        let dir = crate::apps::tests::temp("meta-cache-prune");
        let lib = Library::new(dir.clone());
        let store = Store::with_api(&lib, "https://gizlet.io/api");
        let empty = CatalogPage::default();
        for i in 0..(META_CACHE_MAX_FILES + 6) {
            let q = CatalogQuery { platform: Some(format!("plat-{i}")), ..CatalogQuery::default() };
            store.save_browse_cache(&q, &empty);
        }
        let count = fs::read_dir(store.meta_cache_dir())
            .unwrap()
            .flatten()
            .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("json"))
            .count();
        assert!(count <= META_CACHE_MAX_FILES, "expected <= {META_CACHE_MAX_FILES}, got {count}");
        let _ = fs::remove_dir_all(&dir);
    }
}

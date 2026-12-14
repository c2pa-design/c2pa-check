use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use anyhow::{anyhow, Context};
use base64::Engine as _;
use c2pa_check_core::carry::{
    self, CarryError, CarryOptions, CarryOutcome, ComposeOutcome, DeferredSigner, LocalIdentity,
    PLACEHOLDER_LEN,
};
use c2pa_check_core::media::mime_from_extension;
use c2pa_check_core::report::{CredentialStatus, Report};
use c2pa_check_core::{Options, Verifier};
use clap::{Args, ValueEnum};
use serde::Serialize;
use serde_json::Value;

use crate::api::{Api, ApiError};
use crate::{env, telemetry};

pub const EXIT_REFUSED: u8 = 5;
pub const EXIT_UNPAIRED: u8 = 1;
pub const EXIT_ERROR: u8 = 2;
pub const EXIT_UNAVAILABLE: u8 = 4;
const MAX_WORKERS: usize = 8;
const MAX_COMPOSE_SOURCES: usize = 256;
const MAX_MEDIA_BYTES: u64 = 64 * 1024 * 1024;
const CODE_SIGNING_DISABLED: &str = "signing_disabled";
const CODE_UNREACHABLE: &str = "unreachable";
const LOCAL_NAME: &str = "c2pa-check local identity";
const MODE_HOSTED: &str = "hosted";
const MODE_LOCAL: &str = "local";
const COMPONENT_TITLE: &str = "component";
const EDIT_RULES: [&str; 3] = [
    carry::RULE_DIFFERENT_PICTURE,
    carry::RULE_LOW_QUALITY,
    carry::RULE_NOT_COMPARABLE,
];
const BOUNDARY_BYTES: usize = 12;
const UNAVAILABLE_HINT: &str = "nothing was signed; run `c2pa-check doctor` to check the key, or pass --signer local to sign with a local key";
const SIGNER_HINT: &str = "set C2PA_API_KEY to sign as your organization, or C2PA_SIGN_CERT and C2PA_SIGN_KEY to sign with your own certificate";

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum SignerChoice {
    Auto,
    Own,
    Hosted,
    Local,
}

#[derive(Args)]
pub struct CarryArgs {
    #[arg(long, value_name = "SOURCE", help = "the signed original")]
    from: Option<PathBuf>,
    #[arg(
        long,
        value_name = "DERIVED",
        help = "the converted file to carry the credential into"
    )]
    to: Option<PathBuf>,
    #[arg(
        long,
        value_name = "PATH",
        help = "write here instead of replacing --to"
    )]
    out: Option<PathBuf>,
    #[arg(
        long,
        value_name = "DIR",
        help = "folder of originals, paired with GLOB matches by file stem"
    )]
    from_dir: Option<PathBuf>,
    #[arg(
        value_name = "GLOB",
        help = "derived files to carry when --from-dir is given"
    )]
    paths: Vec<String>,
    #[arg(
        long,
        help = "carry media that cannot be compared as pictures (video, audio)"
    )]
    force: bool,
    #[arg(
        long,
        value_name = "SOURCE",
        num_args = 1..,
        conflicts_with_all = ["from", "from_dir"],
        help = "sign --to as a new work made from these files (each attached as a componentOf ingredient)"
    )]
    compose: Vec<PathBuf>,
    #[arg(
        long,
        help = "sign as an edit of the source: with --from when the output is not the same picture, with --compose instead of c2pa.created"
    )]
    edited: bool,
    #[arg(
        long,
        help = "also embed an invisible TrustMark watermark with an identifier issued by c2pa.design, so a copy that loses its credential can be traced back (needs C2PA_API_KEY)"
    )]
    watermark: bool,
    #[arg(
        long,
        value_enum,
        default_value = "auto",
        help = "who signs: own certificate, c2pa.design (hosted) or a local key; auto takes the first one configured. If that signer cannot sign, carry fails and never signs with another one"
    )]
    signer: SignerChoice,
    #[arg(long, help = "print one JSON document")]
    json: bool,
    #[arg(
        long,
        help = "exit 1 when a derived file has no original, an ambiguous one, or one without a Content Credential"
    )]
    strict: bool,
}

#[derive(Args)]
pub struct KeygenArgs {
    #[arg(long, value_name = "DIR", default_value = ".")]
    out_dir: PathBuf,
    #[arg(long, value_name = "NAME", default_value = "c2pa-check signer")]
    name: String,
    #[arg(long, help = "also print the private key to stdout")]
    stdout: bool,
}

struct Certificate {
    chain: String,
    key: String,
    key_path: Option<PathBuf>,
}

enum Mode {
    Own { chain: String, key: String },
    Hosted(Api),
    Local { chosen: bool },
}

#[derive(Debug, Default, Serialize)]
struct Item {
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    rule: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    source: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    sources: Vec<String>,
    #[serde(rename = "output", skip_serializing_if = "Option::is_none")]
    out: Option<String>,
    derived: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    signer_mode: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    signer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    credential_status: Option<CredentialStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    distance: Option<u32>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    actions: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    carry_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    watermark_id: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    warnings: Vec<String>,
}

struct Run<'a> {
    verifier: &'a Verifier,
    mode: Mode,
    tsa: Option<String>,
    force: bool,
    edited: bool,
    watermark: bool,
    local: Mutex<Option<LocalIdentity>>,
    identity_note: Mutex<Option<String>>,
    hosted: Mutex<Option<HostedSigner>>,
    unavailable: OnceLock<Unavailable>,
}

pub fn run(
    args: CarryArgs,
    verifier: &Verifier,
    project: Option<String>,
    offline: bool,
) -> anyhow::Result<u8> {
    let mode = choose(args.signer, offline, own_certificate, || {
        env::api_key().map(|key| Api::new(env::api_base(), key).with_project(project))
    })?;
    if args.watermark && !matches!(mode, Mode::Hosted(_)) {
        anyhow::bail!(
            "--watermark needs hosted signing (C2PA_API_KEY): the identifier is issued and embedded by c2pa.design"
        );
    }
    if args.watermark && !args.compose.is_empty() {
        anyhow::bail!("--watermark applies to --from/--to carries, not to --compose");
    }
    let context = Run {
        verifier,
        mode,
        tsa: env::value("C2PA_TSA_URL"),
        force: args.force,
        edited: args.edited,
        watermark: args.watermark,
        local: Mutex::new(None),
        identity_note: Mutex::new(None),
        hosted: Mutex::new(None),
        unavailable: OnceLock::new(),
    };

    let items = match (&args.from, &args.to, &args.from_dir) {
        (None, Some(to), None) if !args.compose.is_empty() => {
            let out = args.out.clone().unwrap_or_else(|| to.clone());
            vec![compose_one(&context, &args.compose, to, &out)]
        }
        (None, None, None) if !args.compose.is_empty() => {
            anyhow::bail!("--compose needs --to OUTPUT, the rendered composite to sign")
        }
        (Some(from), Some(to), None) => {
            let out = args.out.clone().unwrap_or_else(|| to.clone());
            vec![carry_one(&context, from, to, &out)]
        }
        (None, None, Some(dir)) if !args.paths.is_empty() => {
            if args.out.is_some() {
                anyhow::bail!("--out only applies to a single --from/--to pair");
            }
            batch(&context, dir, &args.paths)?
        }
        _ => {
            anyhow::bail!("give --from SOURCE --to DERIVED, or GLOB... --from-dir DIR (see --help)")
        }
    };

    report(&items, args.json)?;

    Ok(exit_code(&items, args.strict))
}

fn exit_code(items: &[Item], strict: bool) -> u8 {
    if items.iter().any(|i| i.status == "error") {
        return EXIT_ERROR;
    }
    if items.iter().any(|i| i.status == "unavailable") {
        return EXIT_UNAVAILABLE;
    }
    if items.iter().any(|i| i.status == "refused") {
        return EXIT_REFUSED;
    }
    if strict
        && items
            .iter()
            .any(|i| matches!(i.status, "unpaired" | "ambiguous" | "unsigned"))
    {
        return EXIT_UNPAIRED;
    }
    0
}

fn json_document(items: &[Item]) -> serde_json::Result<String> {
    match items {
        [one] => serde_json::to_string_pretty(one),
        many => serde_json::to_string_pretty(many),
    }
}

fn report(items: &[Item], json: bool) -> anyhow::Result<()> {
    if json {
        println!("{}", json_document(items)?);
        return Ok(());
    }

    let mut unavailable = 0;
    for item in items {
        for warning in &item.warnings {
            eprintln!("warning: {}: {warning}", item.derived);
        }
        if item.status == "unavailable" && item.code.as_deref() != Some(CODE_SIGNING_DISABLED) {
            unavailable += 1;
            if unavailable > 1 {
                continue;
            }
        }
        match item.status {
            "carried" => println!(
                "carried  {} <- {}  ({}, signer {}{})",
                item.out.as_deref().unwrap_or(&item.derived),
                item.source.as_deref().unwrap_or_default(),
                item.credential_status
                    .map_or("unverified", CredentialStatus::as_str),
                item.signer.as_deref().unwrap_or("unknown"),
                item.distance
                    .map(|d| format!(", distance {d}"))
                    .unwrap_or_default(),
            ),
            "composed" => println!(
                "composed {} <- {}  ({}, signer {})",
                item.out.as_deref().unwrap_or(&item.derived),
                item.sources.join(", "),
                item.credential_status
                    .map_or("unverified", CredentialStatus::as_str),
                item.signer.as_deref().unwrap_or("unknown"),
            ),
            "skipped" => println!(
                "skipped  {} (already signed from {})",
                item.out.as_deref().unwrap_or(&item.derived),
                item.source
                    .clone()
                    .unwrap_or_else(|| item.sources.join(", "))
            ),
            other => eprintln!(
                "{other:<8} {}: {}",
                item.derived,
                item.message.as_deref().unwrap_or_default()
            ),
        }
    }
    if unavailable > 1 {
        eprintln!("not signed for the same reason: {} more", unavailable - 1);
    }
    Ok(())
}

fn batch(context: &Run<'_>, dir: &Path, patterns: &[String]) -> anyhow::Result<Vec<Item>> {
    let originals = index_originals(dir)?;
    let derived = crate::expand(patterns)?;

    let jobs: Vec<(PathBuf, Result<PathBuf, &'static str>)> = derived
        .into_iter()
        .map(|path| {
            let path = PathBuf::from(path);
            let pairing = original_for(&originals, &path);
            (path, pairing)
        })
        .collect();

    let workers = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1)
        .clamp(1, MAX_WORKERS);
    let results: Vec<Mutex<Option<Item>>> = jobs.iter().map(|_| Mutex::new(None)).collect();
    let next = std::sync::atomic::AtomicUsize::new(0);

    std::thread::scope(|scope| {
        for _ in 0..workers.min(jobs.len().max(1)) {
            scope.spawn(|| loop {
                let at = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let Some((derived, pairing)) = jobs.get(at) else {
                    break;
                };
                let item = match pairing {
                    Ok(source) => unsigned_in_folder(carry_one(context, source, derived, derived)),
                    Err(status) => Item {
                        derived: derived.display().to_string(),
                        status,
                        message: Some(if *status == "unpaired" {
                            "no original with the same file name in --from-dir".into()
                        } else {
                            "more than one original with the same file name in --from-dir".into()
                        }),
                        ..Item::default()
                    },
                };
                if let Ok(mut slot) = results[at].lock() {
                    *slot = Some(item);
                }
            });
        }
    });

    Ok(results
        .into_iter()
        .filter_map(|slot| slot.into_inner().ok().flatten())
        .collect())
}

fn unsigned_in_folder(mut item: Item) -> Item {
    if item.status == "refused" && item.rule.as_deref() == Some(carry::RULE_SOURCE_UNSIGNED) {
        item.status = "unsigned";
        item.rule = None;
        item.message = Some("the original holds no Content Credential; nothing to carry".into());
    }
    item
}

fn original_for(
    originals: &HashMap<String, Vec<PathBuf>>,
    derived: &Path,
) -> Result<PathBuf, &'static str> {
    let stem = derived
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();
    let mut candidates = originals
        .get(&stem)
        .into_iter()
        .flatten()
        .filter(|p| !same_file(p, derived));
    match (candidates.next(), candidates.next()) {
        (None, _) => Err("unpaired"),
        (Some(one), None) => Ok(one.clone()),
        (Some(_), Some(_)) => Err("ambiguous"),
    }
}

fn same_file(a: &Path, b: &Path) -> bool {
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    }
}

fn index_originals(dir: &Path) -> anyhow::Result<HashMap<String, Vec<PathBuf>>> {
    let mut out: HashMap<String, Vec<PathBuf>> = HashMap::new();
    let pattern = format!("{}/**/*", glob::Pattern::escape(&dir.display().to_string()));
    for entry in glob::glob(&pattern)? {
        let path = entry?;
        if !path.is_file()
            || mime_from_extension(&path.to_string_lossy()) == "application/octet-stream"
        {
            continue;
        }
        if let Some(stem) = path.file_stem() {
            out.entry(stem.to_string_lossy().to_string())
                .or_default()
                .push(path);
        }
    }
    if out.is_empty() {
        anyhow::bail!("{} holds no media files", dir.display());
    }
    Ok(out)
}

fn carry_one(context: &Run<'_>, source_path: &Path, derived_path: &Path, out_path: &Path) -> Item {
    let mut item = Item {
        derived: derived_path.display().to_string(),
        source: Some(source_path.display().to_string()),
        ..Item::default()
    };
    let result = carry_inner(context, source_path, derived_path, out_path, &mut item);
    settle(context, item, result)
}

fn compose_one(
    context: &Run<'_>,
    sources: &[PathBuf],
    output_path: &Path,
    out_path: &Path,
) -> Item {
    let mut item = Item {
        derived: output_path.display().to_string(),
        sources: sources.iter().map(|p| p.display().to_string()).collect(),
        ..Item::default()
    };
    let result = compose_inner(context, sources, output_path, out_path, &mut item);
    settle(context, item, result)
}

fn settle(context: &Run<'_>, mut item: Item, result: Result<(), Failure>) -> Item {
    match result {
        Ok(()) => {}
        Err(Failure::Refused(rule, message)) => {
            item.status = "refused";
            item.rule = rule;
            item.message = Some(message);
        }
        Err(Failure::Error(err)) => {
            item.status = "error";
            item.message = Some(format!("{err:#}"));
        }
        Err(Failure::Unavailable(reason)) => {
            telemetry::note(&format!("api.{}.{}", reason.status, reason.code));
            item.status = "unavailable";
            item.message = Some(format!("{}; {UNAVAILABLE_HINT}", reason.message));
            item.code = Some(reason.code);
        }
    }
    if matches!(item.status, "carried" | "composed") && item.signer_mode == Some(MODE_LOCAL) {
        if let Ok(mut note) = context.identity_note.lock() {
            item.warnings.extend(note.take());
        }
    }
    item
}

pub fn read_media(path: &Path) -> anyhow::Result<Vec<u8>> {
    use std::io::Read;

    let file = std::fs::File::open(path).with_context(|| format!("reading {}", path.display()))?;
    let mut bytes = Vec::new();
    file.take(MAX_MEDIA_BYTES + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("reading {}", path.display()))?;
    if bytes.len() as u64 > MAX_MEDIA_BYTES {
        anyhow::bail!(
            "{} exceeds the {MAX_MEDIA_BYTES} byte limit",
            path.display()
        );
    }
    Ok(bytes)
}

fn file_title(path: &Path) -> Option<String> {
    path.file_name().map(|n| n.to_string_lossy().into_owned())
}

struct Output<'a> {
    unsigned: &'a [u8],
    mime: &'a str,
    to: &'a Path,
    out: &'a Path,
}

fn outgrown(context: &Run<'_>, report: &Report) -> bool {
    let signer = report.signer.as_ref();
    let name = signer.and_then(|s| s.common_name.as_deref().or(s.organization.as_deref()));

    name == Some(LOCAL_NAME) && !matches!(context.mode, Mode::Local { .. })
}

fn output_is_current(
    context: &Run<'_>,
    output: &Output<'_>,
    sources: &[(&[u8], &str)],
    item: &mut Item,
) -> bool {
    if same_file(output.out, output.to) {
        return false;
    }
    let Ok(signed) = read_media(output.out) else {
        return false;
    };
    let mime = mime_from_extension(&output.out.to_string_lossy());
    if !carry::made_from(&signed, mime, sources) {
        return false;
    }
    let Ok(report) = context.verifier.verify(&signed, mime, &Options::default()) else {
        return false;
    };
    let valid = matches!(
        report.credential.status,
        CredentialStatus::ValidTrusted | CredentialStatus::ValidUntrusted
    );

    let current = valid
        && !outgrown(context, &report)
        && if context.watermark {
            carry::watermarked_from(
                (&signed, mime),
                (output.unsigned, output.mime),
                Options::default().max_pixels,
            )
        } else {
            carry::same_pixels(
                (&signed, mime),
                (output.unsigned, output.mime),
                Options::default().max_pixels,
            )
        };
    if current {
        item.status = "skipped";
        item.out = Some(output.out.display().to_string());
    }

    current
}

fn compose_inner(
    context: &Run<'_>,
    sources: &[PathBuf],
    output_path: &Path,
    out_path: &Path,
    item: &mut Item,
) -> Result<(), Failure> {
    if sources.len() > MAX_COMPOSE_SOURCES {
        return Err(Failure::Error(anyhow!(
            "--compose takes at most {MAX_COMPOSE_SOURCES} sources, got {}",
            sources.len()
        )));
    }
    let read = sources
        .iter()
        .map(|path| {
            Ok((
                read_media(path)?,
                mime_from_extension(&path.to_string_lossy()),
                file_title(path).unwrap_or_else(|| COMPONENT_TITLE.into()),
            ))
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    let unsigned = read_media(output_path)?;
    let output = Output {
        unsigned: &unsigned,
        mime: mime_from_extension(&output_path.to_string_lossy()),
        to: output_path,
        out: out_path,
    };
    let components: Vec<carry::Component<'_>> = read
        .iter()
        .map(|(bytes, mime, title)| carry::Component { bytes, mime, title })
        .collect();
    let media: Vec<(&[u8], &str)> = components.iter().map(|c| (c.bytes, c.mime)).collect();
    if output_is_current(context, &output, &media, item) {
        return Ok(());
    }

    compose_signed(context, &components, &output, item)
}

fn compose_signed(
    context: &Run<'_>,
    components: &[carry::Component<'_>],
    output: &Output<'_>,
    item: &mut Item,
) -> Result<(), Failure> {
    let title = file_title(output.to);
    let work = Composite {
        components,
        output: output.unsigned,
        output_mime: output.mime,
        edited: context.edited,
        title: title.as_deref(),
    };
    let (outcome, mode) = match &context.mode {
        Mode::Hosted(api) => (hosted_compose(context, api, &work, item)?, MODE_HOSTED),
        _ => {
            let (signer, mode) = local_signer(context)?;
            (work.compose(signer.as_ref())?, mode)
        }
    };
    let unsigned = components.len() - outcome.components_with_credentials;
    if unsigned > 0 {
        item.warnings.push(format!(
            "{unsigned} of {} sources carry no Content Credential; they are recorded as plain ingredients",
            components.len()
        ));
    }

    verify_and_write(context, &outcome.bytes, output.mime, output.out, item)?;
    item.status = "composed";
    item.signer_mode = Some(mode);
    item.actions = outcome.actions;
    Ok(())
}

struct Composite<'a> {
    components: &'a [carry::Component<'a>],
    output: &'a [u8],
    output_mime: &'a str,
    edited: bool,
    title: Option<&'a str>,
}

impl Composite<'_> {
    fn compose(
        &self,
        signer: &dyn c2pa_check_core::c2pa::Signer,
    ) -> Result<ComposeOutcome, CarryError> {
        carry::compose(
            self.components,
            self.output,
            self.output_mime,
            self.edited,
            self.title,
            signer,
        )
    }
}

fn verify_and_write(
    context: &Run<'_>,
    bytes: &[u8],
    mime: &str,
    out_path: &Path,
    item: &mut Item,
) -> Result<(), Failure> {
    let verified = context
        .verifier
        .verify(bytes, mime, &Options::default())
        .map_err(|e| Failure::Error(anyhow!("the signed file does not verify: {e}")))?;
    let status = verified.credential.status;
    if !matches!(
        status,
        CredentialStatus::ValidTrusted | CredentialStatus::ValidUntrusted
    ) {
        let codes: Vec<&str> = verified
            .validation
            .errors
            .iter()
            .map(|e| e.code.as_str())
            .collect();
        return Err(Failure::Error(anyhow!(
            "the signed file verifies as {} ({}); it was not written",
            status.as_str(),
            codes.join(", ")
        )));
    }

    write_atomically(out_path, bytes)?;
    item.out = Some(out_path.display().to_string());
    item.credential_status = Some(status);
    item.signer = verified
        .signer
        .and_then(|s| s.common_name.or(s.organization))
        .or(item.signer.take());
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Unavailable {
    status: u16,
    code: String,
    message: String,
}

impl From<ApiError> for Unavailable {
    fn from(err: ApiError) -> Self {
        Self {
            status: err.status,
            message: err.to_string(),
            code: match (err.status, err.code.is_empty()) {
                (0, _) => CODE_UNREACHABLE.into(),
                (status, true) => format!("http_{status}"),
                _ => err.code,
            },
        }
    }
}

enum Failure {
    Refused(Option<String>, String),
    Error(anyhow::Error),
    Unavailable(Unavailable),
}

impl From<ApiError> for Failure {
    fn from(err: ApiError) -> Self {
        match err.status {
            _ if err.code == "carry_rejected" => Self::Refused(err.rule, err.detail),
            0 | 401..=404 | 409 | 429 | 500.. => Self::Unavailable(err.into()),
            _ => Self::Error(anyhow!(err)),
        }
    }
}

impl From<anyhow::Error> for Failure {
    fn from(err: anyhow::Error) -> Self {
        Self::Error(err)
    }
}

impl From<CarryError> for Failure {
    fn from(err: CarryError) -> Self {
        if err.refused() {
            Self::Refused(err.rule().map(str::to_string), err.to_string())
        } else {
            Self::Error(anyhow!(err))
        }
    }
}

fn carry_inner(
    context: &Run<'_>,
    source_path: &Path,
    derived_path: &Path,
    out_path: &Path,
    item: &mut Item,
) -> Result<(), Failure> {
    let source = read_media(source_path)?;
    let converted = read_media(derived_path)?;
    let source_mime = mime_from_extension(&source_path.to_string_lossy());
    let derived_mime = mime_from_extension(&derived_path.to_string_lossy());

    carry::require_credential(&source, source_mime)?;

    if carry::already_carried(&source, source_mime, &converted, derived_mime)
        && !context
            .verifier
            .verify(&converted, derived_mime, &Options::default())
            .is_ok_and(|report| outgrown(context, &report))
    {
        item.status = "skipped";
        return Ok(());
    }
    let unsigned = Output {
        unsigned: &converted,
        mime: derived_mime,
        to: derived_path,
        out: out_path,
    };
    if output_is_current(context, &unsigned, &[(&source, source_mime)], item) {
        return Ok(());
    }

    let (derived, soft_binding) = match (&context.mode, context.watermark) {
        (Mode::Hosted(api), true) => {
            let (marked, binding) = embed_watermark(context, api, &converted, derived_mime)?;
            item.watermark_id = Some(binding.value.clone());
            (marked, Some(binding))
        }
        _ => (converted, None),
    };
    let pair = Pair {
        source: &source,
        source_mime,
        derived: &derived,
        derived_mime,
    };
    let output = Output {
        unsigned: pair.derived,
        mime: pair.derived_mime,
        to: derived_path,
        out: out_path,
    };

    let options = CarryOptions {
        force: context.force,
        title: file_title(derived_path),
        max_pixels: Options::default().max_pixels,
        soft_binding,
    };

    let outcome = match sign_pair(context, &pair, &options, item) {
        Err(Failure::Refused(Some(rule), _))
            if context.edited && EDIT_RULES.contains(&rule.as_str()) =>
        {
            item.warnings.push(format!(
                "the output is not shown to be the same picture as the source ({rule}); signed as an edit of it"
            ));
            item.sources = item.source.take().into_iter().collect();
            let title = file_title(source_path).unwrap_or_else(|| COMPONENT_TITLE.into());
            let parent = carry::Component {
                bytes: pair.source,
                mime: pair.source_mime,
                title: &title,
            };

            return compose_signed(context, &[parent], &output, item);
        }
        other => other?,
    };

    if !outcome.source_valid {
        item.warnings.push(
            "the source credential does not validate; it is carried as an ingredient with that status"
                .into(),
        );
    }

    verify_and_write(context, &outcome.bytes, pair.derived_mime, out_path, item)?;
    item.status = "carried";
    item.actions = outcome.actions;
    item.distance = outcome.distance;
    Ok(())
}

fn sign_pair(
    context: &Run<'_>,
    pair: &Pair<'_>,
    options: &CarryOptions,
    item: &mut Item,
) -> Result<CarryOutcome, Failure> {
    if let Mode::Hosted(api) = &context.mode {
        return hosted(context, api, pair, options, item);
    }

    let (signer, mode) = local_signer(context)?;
    let outcome = pair.carry(signer.as_ref(), options)?;
    item.signer_mode = Some(mode);
    Ok(outcome)
}

struct Pair<'a> {
    source: &'a [u8],
    source_mime: &'a str,
    derived: &'a [u8],
    derived_mime: &'a str,
}

impl Pair<'_> {
    fn carry(
        &self,
        signer: &dyn c2pa_check_core::c2pa::Signer,
        options: &CarryOptions,
    ) -> Result<CarryOutcome, CarryError> {
        carry::carry(
            self.source,
            self.source_mime,
            self.derived,
            self.derived_mime,
            signer,
            options,
        )
    }
}

type BoxedSigner = Box<dyn c2pa_check_core::c2pa::Signer + Send + Sync>;

fn local_signer(context: &Run<'_>) -> Result<(BoxedSigner, &'static str), Failure> {
    Ok(match &context.mode {
        Mode::Own { chain, key } => (carry::local_signer(chain, key, context.tsa.clone())?, "own"),
        _ => (local_identity_signer(context)?, MODE_LOCAL),
    })
}

fn local_identity_signer(context: &Run<'_>) -> Result<BoxedSigner, Failure> {
    let mut slot = context
        .local
        .lock()
        .map_err(|_| Failure::Error(anyhow!("local identity lock poisoned")))?;
    let identity = match slot.take() {
        Some(identity) => identity,
        None => {
            let (identity, note) = load_or_create_identity(identity_dir().as_deref())?;
            if matches!(context.mode, Mode::Local { chosen: false }) {
                if let Ok(mut pending) = context.identity_note.lock() {
                    *pending = Some(note);
                }
            }
            identity
        }
    };
    let signer = carry::local_signer(&identity.chain_pem, &identity.key_pem, context.tsa.clone());
    *slot = Some(identity);
    Ok(signer?)
}

fn identity_dir() -> Option<PathBuf> {
    env::config_dir().map(|dir| dir.join("identity"))
}

fn load_or_create_identity(dir: Option<&Path>) -> Result<(LocalIdentity, String), Failure> {
    if let Some(dir) = dir {
        let (cert, key) = (dir.join("cert.pem"), dir.join("key.pem"));
        if let (Ok(chain_pem), Ok(key_pem)) = (
            std::fs::read_to_string(&cert),
            std::fs::read_to_string(&key),
        ) {
            return Ok((
                LocalIdentity { chain_pem, key_pem },
                format!(
                    "signed with the local key in {}; {SIGNER_HINT}",
                    dir.display()
                ),
            ));
        }
    }

    let identity = carry::generate_identity(LOCAL_NAME)?;
    let saved = dir.is_some_and(|dir| save_identity(dir, &identity).is_ok());
    let note = if saved {
        format!(
            "created a local signing key in {}; {SIGNER_HINT}",
            dir.map(|d| d.display().to_string()).unwrap_or_default()
        )
    } else {
        format!("signed with a one-time key that was not saved; {SIGNER_HINT}")
    };
    Ok((identity, note))
}

fn save_identity(dir: &Path, identity: &LocalIdentity) -> anyhow::Result<()> {
    std::fs::create_dir_all(dir)?;
    write_private(&dir.join("key.pem"), identity.key_pem.as_bytes())?;
    write_atomically(&dir.join("cert.pem"), identity.chain_pem.as_bytes())?;
    Ok(())
}

pub fn write_private(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    use std::io::Write;

    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("writing {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn write_atomically(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "carried".into());
    let temp = path.with_file_name(format!(".{name}.c2pa-check.tmp"));
    let written = std::fs::write(&temp, bytes)
        .with_context(|| format!("writing {}", temp.display()))
        .and_then(|()| {
            std::fs::rename(&temp, path).with_context(|| format!("replacing {}", path.display()))
        });
    if written.is_err() {
        std::fs::remove_file(&temp).ok();
    }
    written
}

#[derive(Clone)]
struct HostedSigner {
    chain: Vec<Vec<u8>>,
    name: Option<String>,
    project: Option<String>,
}

fn hosted(
    context: &Run<'_>,
    api: &Api,
    pair: &Pair<'_>,
    options: &CarryOptions,
    item: &mut Item,
) -> Result<CarryOutcome, Failure> {
    let organization = hosted_signer(context, api)?;
    let signer = DeferredSigner::new(organization.chain.clone(), carry::new_placeholder()?);
    let outcome = pair.carry(&signer, options)?;
    let pending = Pending {
        source: Some((pair.source, pair.source_mime)),
        bytes: &outcome.bytes,
        mime: pair.derived_mime,
        organization,
        watermark_id: options.soft_binding.as_ref().map(|b| b.value.as_str()),
    };
    let bytes = countersign(context, api, &signer, &pending, item)?;

    Ok(CarryOutcome { bytes, ..outcome })
}

fn hosted_compose(
    context: &Run<'_>,
    api: &Api,
    work: &Composite<'_>,
    item: &mut Item,
) -> Result<ComposeOutcome, Failure> {
    let organization = hosted_signer(context, api)?;
    let signer = DeferredSigner::new(organization.chain.clone(), carry::new_placeholder()?);
    let outcome = work.compose(&signer)?;
    let pending = Pending {
        source: None,
        bytes: &outcome.bytes,
        mime: work.output_mime,
        organization,
        watermark_id: None,
    };
    let bytes = countersign(context, api, &signer, &pending, item)?;

    Ok(ComposeOutcome { bytes, ..outcome })
}

struct Pending<'a> {
    source: Option<(&'a [u8], &'a str)>,
    bytes: &'a [u8],
    mime: &'a str,
    organization: HostedSigner,
    watermark_id: Option<&'a str>,
}

fn countersign(
    context: &Run<'_>,
    api: &Api,
    signer: &DeferredSigner,
    pending: &Pending<'_>,
    item: &mut Item,
) -> Result<Vec<u8>, Failure> {
    let tbs = signer
        .take_tbs()
        .ok_or_else(|| anyhow!("the manifest was built without a signature request"))?;

    let boundary = boundary()?;
    let source_len = pending.source.map_or(0, |(bytes, _)| bytes.len());
    let mut body = Vec::with_capacity(source_len + pending.bytes.len() + tbs.len() + 1024);
    if let Some((source, mime)) = pending.source {
        part(
            &mut body,
            &boundary,
            "source",
            Some(("source", mime)),
            source,
        );
    }
    part(
        &mut body,
        &boundary,
        "derived",
        Some(("derived", pending.mime)),
        pending.bytes,
    );
    part(
        &mut body,
        &boundary,
        "tbs",
        Some(("tbs", "application/octet-stream")),
        &tbs,
    );
    part(
        &mut body,
        &boundary,
        "placeholder",
        None,
        hex::encode(signer.placeholder()).as_bytes(),
    );
    if let Some(project) = &pending.organization.project {
        part(&mut body, &boundary, "project_id", None, project.as_bytes());
    }
    if let Some(id) = pending.watermark_id {
        part(&mut body, &boundary, "watermark_id", None, id.as_bytes());
    }
    body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());

    let content_type = format!("multipart/form-data; boundary={boundary}");
    let refuses_every_file =
        |reason: &Unavailable| pending.source.is_some() || reason.code != CODE_SIGNING_DISABLED;
    let response = reach(context, refuses_every_file, || {
        api.upload("/sign", &[("Content-Type", &content_type)], &body)
    })?
    .json();

    let signature = response
        .get("signature")
        .and_then(Value::as_str)
        .and_then(|text| base64::engine::general_purpose::STANDARD.decode(text).ok())
        .filter(|s| s.len() == PLACEHOLDER_LEN)
        .ok_or_else(|| anyhow!("the signing response had no signature"))?;
    let bytes = carry::patch_placeholder(pending.bytes, signer.placeholder(), &signature)
        .map_err(|e| anyhow!(e))?;

    item.signer_mode = Some(MODE_HOSTED);
    item.carry_id = response
        .get("carry_id")
        .and_then(Value::as_str)
        .map(str::to_string);
    item.signer = response
        .get("signer_name")
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
        .map(str::to_string)
        .or_else(|| pending.organization.name.clone());

    Ok(bytes)
}

fn reach<T>(
    context: &Run<'_>,
    ends_the_run: impl FnOnce(&Unavailable) -> bool,
    request: impl FnOnce() -> Result<T, ApiError>,
) -> Result<T, Failure> {
    if let Some(reason) = context.unavailable.get() {
        return Err(Failure::Unavailable(reason.clone()));
    }

    request().map_err(|err| {
        let failure = Failure::from(err);
        if let Failure::Unavailable(reason) = &failure {
            if ends_the_run(reason) {
                let _ = context.unavailable.set(reason.clone());
            }
        }
        failure
    })
}

fn hosted_signer(context: &Run<'_>, api: &Api) -> Result<HostedSigner, Failure> {
    let mut cached = context
        .hosted
        .lock()
        .map_err(|_| anyhow!("hosted signer lock poisoned"))?;
    if let Some(signer) = cached.as_ref() {
        return Ok(signer.clone());
    }

    let (project, response) = reach(
        context,
        |_| true,
        || {
            let project = api.project_id()?.map(str::to_string);
            let response = api.call(
                "POST",
                "/sign/certificate",
                Some(&api.scoped(serde_json::json!({}))?),
            )?;
            Ok((project, response))
        },
    )?;
    let pems: Vec<&str> = response
        .get("certificate_chain")
        .and_then(Value::as_array)
        .map(|items| items.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let chain = carry::pem_chain_to_der(&pems.concat())
        .map_err(|_| anyhow!("the certificate response had no chain"))?;
    let name = response
        .get("signer_name")
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
        .map(str::to_string);

    Ok(cached
        .insert(HostedSigner {
            chain,
            name,
            project,
        })
        .clone())
}

fn part(body: &mut Vec<u8>, boundary: &str, name: &str, file: Option<(&str, &str)>, bytes: &[u8]) {
    body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
    match file {
        Some((filename, mime)) => body.extend_from_slice(
            format!(
                "Content-Disposition: form-data; name=\"{name}\"; filename=\"{filename}\"\r\nContent-Type: {mime}\r\n\r\n"
            )
            .as_bytes(),
        ),
        None => body.extend_from_slice(format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n").as_bytes()),
    }
    body.extend_from_slice(bytes);
    body.extend_from_slice(b"\r\n");
}

fn boundary() -> anyhow::Result<String> {
    let mut random = [0u8; BOUNDARY_BYTES];
    getrandom::fill(&mut random).map_err(|e| anyhow!("no random source: {e}"))?;
    Ok(format!("c2pa-check-{}", hex::encode(random)))
}

const WATERMARK_MEDIA: [&str; 3] = ["image/jpeg", "image/png", "image/webp"];

fn embed_watermark(
    context: &Run<'_>,
    api: &Api,
    image: &[u8],
    mime: &str,
) -> Result<(Vec<u8>, carry::SoftBinding), Failure> {
    if !WATERMARK_MEDIA.contains(&mime) {
        return Err(Failure::Refused(
            Some("watermark_unsupported".into()),
            format!("{mime} cannot carry a watermark; only JPEG, PNG and WebP can"),
        ));
    }

    let reply = reach(
        context,
        |_| true,
        || {
            api.upload(
                "/assets/watermark",
                &[
                    ("Content-Type", "application/octet-stream"),
                    ("X-Media-Type", mime),
                ],
                image,
            )
        },
    )?;
    let header = |name: &str| {
        reply
            .header(name)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
    };
    match (header("x-watermark-id"), header("x-watermark-algorithm")) {
        (Some(value), Some(algorithm)) if !reply.body.is_empty() => {
            Ok((reply.body, carry::SoftBinding { algorithm, value }))
        }
        _ => Err(Failure::Error(anyhow!(
            "watermark: the response had no identifier"
        ))),
    }
}

type PemFile = (String, Option<PathBuf>);

fn pem_from_env(name: &str) -> anyhow::Result<Option<PemFile>> {
    if let Some(path) = env::value(&format!("{name}_FILE")) {
        let path = PathBuf::from(path);
        let text = std::fs::read_to_string(&path)
            .with_context(|| format!("cannot read {name}_FILE {}", path.display()))?;
        return Ok(Some((text, Some(path))));
    }
    match env::value(name) {
        Some(value) if value.contains("-----BEGIN") => Ok(Some((value, None))),
        Some(path) => {
            let path = PathBuf::from(path);
            let text = std::fs::read_to_string(&path)
                .with_context(|| format!("cannot read {name} {}", path.display()))?;
            Ok(Some((text, Some(path))))
        }
        None => Ok(None),
    }
}

fn own_certificate() -> anyhow::Result<Option<Certificate>> {
    paired(
        pem_from_env("C2PA_SIGN_CERT")?,
        pem_from_env("C2PA_SIGN_KEY")?,
    )
}

fn paired(cert: Option<PemFile>, key: Option<PemFile>) -> anyhow::Result<Option<Certificate>> {
    match (cert, key) {
        (Some((chain, _)), Some((key, key_path))) => Ok(Some(Certificate {
            chain,
            key,
            key_path,
        })),
        (None, None) => Ok(None),
        _ => anyhow::bail!("C2PA_SIGN_CERT and C2PA_SIGN_KEY must both be set"),
    }
}

fn choose(
    choice: SignerChoice,
    offline: bool,
    own: impl FnOnce() -> anyhow::Result<Option<Certificate>>,
    api: impl FnOnce() -> Option<Api>,
) -> anyhow::Result<Mode> {
    if matches!(choice, SignerChoice::Auto | SignerChoice::Own) {
        if let Some(Certificate {
            chain,
            key,
            key_path,
        }) = own()?
        {
            if let Some(path) = key_path.filter(|path| loose_permissions(path)) {
                eprintln!(
                    "warning: {} is readable by other users; chmod 600 it",
                    path.display()
                );
            }
            return Ok(Mode::Own { chain, key });
        }
        if choice == SignerChoice::Own {
            anyhow::bail!("--signer own needs C2PA_SIGN_CERT and C2PA_SIGN_KEY");
        }
    }
    if choice != SignerChoice::Local {
        match api() {
            Some(_) if offline => anyhow::bail!(
                "hosted signing sends files to c2pa.design, which --offline rules out; pass --signer local to sign on this machine"
            ),
            Some(api) => return Ok(Mode::Hosted(api)),
            None if choice == SignerChoice::Hosted => {
                anyhow::bail!("--signer hosted needs C2PA_API_KEY, which is not set")
            }
            None => {}
        }
    }

    Ok(Mode::Local {
        chosen: choice == SignerChoice::Local,
    })
}

fn loose_permissions(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).is_ok_and(|m| m.permissions().mode() & 0o077 != 0)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

pub fn keygen(args: KeygenArgs) -> anyhow::Result<u8> {
    let identity = carry::generate_identity(&args.name)?;
    std::fs::create_dir_all(&args.out_dir)?;
    let cert = args.out_dir.join("cert.pem");
    let key = args.out_dir.join("key.pem");
    write_atomically(&cert, identity.chain_pem.as_bytes())?;
    write_private(&key, identity.key_pem.as_bytes())?;

    println!(
        "wrote {} (certificate chain) and {} (private key, mode 600)",
        cert.display(),
        key.display()
    );
    println!();
    println!("Store both as CI secrets named C2PA_SIGN_CERT and C2PA_SIGN_KEY, then:");
    println!();
    println!("  GitHub Actions:");
    println!(
        "    - run: npx -y c2pa-check carry --from src/hero.png --to public/hero.webp --signer own"
    );
    println!("      env:");
    println!("        C2PA_SIGN_CERT: ${{{{ secrets.C2PA_SIGN_CERT }}}}");
    println!("        C2PA_SIGN_KEY: ${{{{ secrets.C2PA_SIGN_KEY }}}}");
    println!();
    println!("  Docker (the key never enters an image layer):");
    println!("    RUN --mount=type=secret,id=c2pa_cert,env=C2PA_SIGN_CERT \\");
    println!("        --mount=type=secret,id=c2pa_key,env=C2PA_SIGN_KEY \\");
    println!(
        "        npx -y c2pa-check carry --from src/hero.png --to public/hero.webp --signer own"
    );
    println!(
        "    docker build --secret id=c2pa_cert,src=cert.pem --secret id=c2pa_key,src=key.pem ."
    );
    println!();
    println!(
        "Never COPY or ARG the key into an image. This certificate is not on the C2PA trust list:"
    );
    println!("files signed with it verify as valid_untrusted.");

    if args.stdout {
        println!();
        print!("{}", identity.key_pem);
    }

    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_server::serve;

    fn item(status: &'static str) -> Item {
        Item {
            status,
            ..Item::default()
        }
    }

    #[test]
    fn errors_win_over_refusals_and_refusals_over_success() {
        assert_eq!(exit_code(&[item("carried"), item("skipped")], false), 0);
        assert_eq!(
            exit_code(&[item("carried"), item("refused")], false),
            EXIT_REFUSED
        );
        assert_eq!(
            exit_code(&[item("refused"), item("error")], false),
            EXIT_ERROR
        );
    }

    #[test]
    fn a_signer_that_is_unavailable_has_its_own_exit_code() {
        assert_eq!(
            exit_code(&[item("refused"), item("unavailable")], false),
            EXIT_UNAVAILABLE
        );
        assert_eq!(
            exit_code(&[item("error"), item("unavailable")], false),
            EXIT_ERROR
        );
        assert_eq!(EXIT_UNAVAILABLE, 4);
    }

    #[test]
    fn unpaired_files_fail_only_in_strict_mode() {
        assert_eq!(exit_code(&[item("carried"), item("unpaired")], false), 0);
        assert_eq!(exit_code(&[item("ambiguous")], true), EXIT_UNPAIRED);
    }

    #[test]
    fn a_multipart_part_carries_its_name_type_and_bytes() {
        let mut body = Vec::new();
        part(
            &mut body,
            "b",
            "derived",
            Some(("derived", "image/webp")),
            b"RIFF",
        );
        part(&mut body, "b", "placeholder", None, b"ab");
        let text = String::from_utf8_lossy(&body);

        assert!(text.contains(
            "name=\"derived\"; filename=\"derived\"\r\nContent-Type: image/webp\r\n\r\nRIFF\r\n"
        ));
        assert!(text.contains("name=\"placeholder\"\r\n\r\nab\r\n"));
    }

    #[test]
    fn the_key_is_never_written_to_a_report() {
        let mut report = item("carried");
        report.warnings.push(SIGNER_HINT.into());
        let text = serde_json::to_string(&report).unwrap();

        assert!(!text.contains("PRIVATE KEY"));
        assert!(!text.contains("Bearer"));
    }

    #[test]
    fn a_private_file_is_written_owner_only() {
        let dir = std::env::temp_dir().join(format!("c2pa-check-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("key.pem");

        write_private(&path, b"secret").unwrap();

        assert!(!loose_permissions(&path));
        std::fs::remove_dir_all(&dir).ok();
    }

    fn scratch(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("c2pa-check-carry-{name}-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_derived_file_pairs_with_the_one_original_of_its_stem() {
        let mut originals: HashMap<String, Vec<PathBuf>> = HashMap::new();
        originals.insert("hero".into(), vec![PathBuf::from("src/hero.png")]);
        originals.insert(
            "logo".into(),
            vec![PathBuf::from("src/logo.png"), PathBuf::from("src/logo.jpg")],
        );
        originals.insert("self".into(), vec![PathBuf::from("out/self.webp")]);

        assert_eq!(
            original_for(&originals, Path::new("out/hero.webp")),
            Ok(PathBuf::from("src/hero.png"))
        );
        assert_eq!(
            original_for(&originals, Path::new("out/logo.webp")),
            Err("ambiguous")
        );
        assert_eq!(
            original_for(&originals, Path::new("out/other.webp")),
            Err("unpaired")
        );
        assert_eq!(
            original_for(&originals, Path::new("out/self.webp")),
            Err("unpaired")
        );
    }

    #[test]
    fn originals_are_indexed_by_stem_and_non_media_is_skipped() {
        let dir = scratch("index");
        std::fs::create_dir_all(dir.join("nested")).unwrap();
        for name in ["a.png", "nested/b.jpg", "notes.txt"] {
            std::fs::write(dir.join(name), b"x").unwrap();
        }

        let index = index_originals(&dir).unwrap();
        let empty = scratch("index-empty");
        let none = index_originals(&empty);
        std::fs::remove_dir_all(&dir).ok();
        std::fs::remove_dir_all(&empty).ok();

        let mut stems: Vec<&String> = index.keys().collect();
        stems.sort();
        assert_eq!(stems, ["a", "b"]);
        assert!(none.is_err());
    }

    #[test]
    fn one_result_is_an_object_and_several_are_an_array() {
        let one: Value = serde_json::from_str(&json_document(&[item("carried")]).unwrap()).unwrap();
        let two: Value =
            serde_json::from_str(&json_document(&[item("carried"), item("refused")]).unwrap())
                .unwrap();

        assert_eq!(one["status"], "carried");
        assert_eq!(two.as_array().map(Vec::len), Some(2));
    }

    #[test]
    fn an_atomic_write_replaces_the_file_and_leaves_no_temp() {
        let dir = scratch("atomic");
        let path = dir.join("hero.webp");
        std::fs::write(&path, b"old").unwrap();

        write_atomically(&path, b"new").unwrap();
        let missing = write_atomically(&dir.join("absent/hero.webp"), b"x");
        let left: Vec<_> = std::fs::read_dir(&dir).unwrap().flatten().collect();
        let content = std::fs::read(&path).unwrap();
        std::fs::remove_dir_all(&dir).ok();

        assert_eq!(content, b"new");
        assert!(missing.is_err());
        assert_eq!(left.len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn a_private_file_that_existed_with_loose_permissions_is_tightened() {
        use std::os::unix::fs::PermissionsExt;

        let dir = scratch("loose");
        let path = dir.join("key.pem");
        std::fs::write(&path, b"old").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

        write_private(&path, b"secret").unwrap();
        let loose = loose_permissions(&path);
        std::fs::remove_dir_all(&dir).ok();

        assert!(!loose);
    }

    #[test]
    fn boundaries_are_random() {
        let a = boundary().unwrap();
        let b = boundary().unwrap();

        assert_ne!(a, b);
        assert_eq!(a.len(), "c2pa-check-".len() + 2 * BOUNDARY_BYTES);
    }

    fn test_api(base: String) -> Api {
        Api::new(base, "c2pa_live_key".into())
            .without_waiting()
            .with_project_id(None)
    }

    fn failure_of(status: u16, body: &'static str) -> String {
        let (base, server) = serve(1, move |_| (status, body.to_string()));
        let failure = test_api(base).upload("/sign", &[], b"{}").err();
        server.join().unwrap();

        match failure.map(Failure::from) {
            None => "signed".into(),
            Some(Failure::Refused(rule, message)) => {
                format!("refused {} {message}", rule.unwrap_or_default())
            }
            Some(Failure::Unavailable(reason)) => format!("unavailable {}", reason.code),
            Some(Failure::Error(err)) => format!("error {err}"),
        }
    }

    #[test]
    fn an_answer_is_a_signature_a_refusal_of_the_file_or_an_unavailable_signer() {
        let cases = [
            (200, r#"{"ok":true}"#, "signed"),
            (401, "", "unavailable http_401"),
            (
                401,
                r#"{"error":{"code":"unauthorized"}}"#,
                "unavailable unauthorized",
            ),
            (
                402,
                r#"{"error":{"code":"usage_limit_exceeded","retryable":false}}"#,
                "unavailable usage_limit_exceeded",
            ),
            (
                403,
                r#"{"error":{"code":"forbidden"}}"#,
                "unavailable forbidden",
            ),
            (
                409,
                r#"{"error":{"code":"project_archived"}}"#,
                "unavailable project_archived",
            ),
            (
                422,
                r#"{"error":{"code":"carry_rejected","message":"not the same picture","details":{"rule":"different_picture"}}}"#,
                "refused different_picture not the same picture",
            ),
            (
                400,
                r#"{"error":{"code":"invalid_request","message":"bad"}}"#,
                "error c2pa.design answered HTTP 400 invalid_request: bad",
            ),
        ];

        for (status, body, expected) in cases {
            assert_eq!(failure_of(status, body), expected);
        }
    }

    fn own() -> anyhow::Result<Option<Certificate>> {
        Ok(Some(Certificate {
            chain: "chain".into(),
            key: "key".into(),
            key_path: None,
        }))
    }

    fn chosen(
        choice: SignerChoice,
        offline: bool,
        certificate: fn() -> anyhow::Result<Option<Certificate>>,
        has_key: bool,
    ) -> String {
        let api = || has_key.then(|| test_api("http://127.0.0.1:9/v1".into()));
        match choose(choice, offline, certificate, api) {
            Ok(Mode::Own { .. }) => "own".into(),
            Ok(Mode::Hosted(_)) => "hosted".into(),
            Ok(Mode::Local { chosen: true }) => "local, chosen".into(),
            Ok(Mode::Local { chosen: false }) => "local".into(),
            Err(err) => format!("error: {err}"),
        }
    }

    #[test]
    fn auto_takes_the_first_configured_signer() {
        assert_eq!(chosen(SignerChoice::Auto, false, own, true), "own");
        assert_eq!(
            chosen(SignerChoice::Auto, false, || Ok(None), true),
            "hosted"
        );
        assert_eq!(
            chosen(SignerChoice::Auto, false, || Ok(None), false),
            "local"
        );
    }

    #[test]
    fn a_named_signer_is_that_signer_or_an_error() {
        assert_eq!(chosen(SignerChoice::Own, false, own, true), "own");
        assert_eq!(chosen(SignerChoice::Hosted, false, own, true), "hosted");
        assert_eq!(
            chosen(SignerChoice::Local, true, own, true),
            "local, chosen"
        );
        assert!(chosen(SignerChoice::Own, false, || Ok(None), true).starts_with("error: --signer"));
        assert!(chosen(SignerChoice::Hosted, false, own, false).starts_with("error: --signer"));
    }

    #[test]
    fn a_broken_certificate_setting_is_never_replaced_by_another_signer() {
        let broken = || Err(anyhow!("C2PA_SIGN_CERT and C2PA_SIGN_KEY must both be set"));

        assert!(chosen(SignerChoice::Auto, false, broken, true).starts_with("error"));
        assert_eq!(chosen(SignerChoice::Hosted, false, broken, true), "hosted");
        assert!(paired(Some(("chain".into(), None)), None).is_err());
        assert!(paired(None, Some(("key".into(), None))).is_err());
        assert!(paired(None, None).unwrap().is_none());
    }

    #[test]
    fn offline_never_sends_a_file_to_be_signed() {
        assert!(chosen(SignerChoice::Auto, true, || Ok(None), true).contains("--offline"));
        assert!(chosen(SignerChoice::Hosted, true, || Ok(None), true).contains("--offline"));
        assert_eq!(chosen(SignerChoice::Auto, true, own, true), "own");
        assert_eq!(
            chosen(SignerChoice::Auto, true, || Ok(None), false),
            "local"
        );
    }

    fn picture() -> image::DynamicImage {
        image::DynamicImage::ImageRgb8(image::RgbImage::from_fn(400, 300, |x, y| {
            let fx = x as f32 / 400.0;
            let fy = y as f32 / 300.0;
            let v = ((fx * 17.0).sin() * (fy * 11.0).cos() + (fx * fy * 23.0).sin()) * 60.0 + 128.0;
            image::Rgb([v as u8, (v * 0.7 + fx * 60.0) as u8, (255.0 - v) as u8])
        }))
    }

    fn encoded(image: &image::DynamicImage, format: image::ImageFormat) -> Vec<u8> {
        let mut out = std::io::Cursor::new(Vec::new());
        image.write_to(&mut out, format).unwrap();
        out.into_inner()
    }

    fn signed_png(identity: &LocalIdentity) -> Vec<u8> {
        let signer = carry::local_signer(&identity.chain_pem, &identity.key_pem, None).unwrap();
        let context = c2pa::Context::new()
            .with_settings(serde_json::json!({
                "builder": {"thumbnail": {"enabled": false}},
                "verify": {"verify_after_sign": false}
            }))
            .unwrap();
        let mut builder = c2pa::Builder::from_context(context)
            .with_definition(serde_json::json!({
                "claim_generator_info": [{"name": "test-generator", "version": "1"}],
                "title": "generated.png",
                "format": "image/png",
                "assertions": [{"label": "c2pa.actions", "data": {"actions": [{"action": "c2pa.created", "digitalSourceType": "http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia"}]}}]
            }))
            .unwrap();
        let mut out = std::io::Cursor::new(Vec::new());
        builder
            .sign(
                signer.as_ref(),
                "image/png",
                &mut std::io::Cursor::new(encoded(&picture(), image::ImageFormat::Png)),
                &mut out,
            )
            .unwrap();
        out.into_inner()
    }

    fn multipart_field<'a>(body: &'a [u8], boundary: &str, name: &str) -> &'a [u8] {
        let marker = format!("name=\"{name}\"");
        let start = body
            .windows(marker.len())
            .position(|w| w == marker.as_bytes())
            .expect("the field is present");
        let content = start
            + body[start..]
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .expect("the part has headers")
            + 4;
        let end_marker = format!("\r\n--{boundary}");
        let end = content
            + body[content..]
                .windows(end_marker.len())
                .position(|w| w == end_marker.as_bytes())
                .expect("the part ends");
        &body[content..end]
    }

    #[test]
    fn a_hosted_carry_patches_the_returned_signature_and_verifies() {
        let (base, server, sent) = sign_as_organization(2, "carry_1");

        let dir = scratch("hosted");
        let generator = carry::generate_identity("Test Generator").unwrap();
        let (source, webp) = (
            signed_png(&generator),
            encoded(&picture(), image::ImageFormat::WebP),
        );
        std::fs::write(dir.join("hero.png"), &source).unwrap();
        std::fs::write(dir.join("hero.webp"), &webp).unwrap();
        let verifier = Verifier::new(
            &c2pa_check_core::TrustBundle::default(),
            c2pa_check_core::report::TrustSelector::None,
        )
        .unwrap();
        let context = Run {
            verifier: &verifier,
            mode: Mode::Hosted(test_api(base)),
            tsa: None,
            force: false,
            edited: false,
            watermark: false,
            local: Mutex::new(None),
            identity_note: Mutex::new(None),
            hosted: Mutex::new(None),
            unavailable: OnceLock::new(),
        };

        let item = carry_one(
            &context,
            &dir.join("hero.png"),
            &dir.join("hero.webp"),
            &dir.join("hero.carried.webp"),
        );
        let paths = server.join().unwrap();
        let carried = std::fs::read(dir.join("hero.carried.webp"));
        std::fs::remove_dir_all(&dir).ok();
        let signing = sent.recv().unwrap();
        let added = own_overhead(carried.as_deref().unwrap_or_default(), &webp, &source);

        assert_eq!(item.status, "carried", "{:?}", item.message);
        assert_eq!(item.signer_mode, Some("hosted"));
        assert_eq!(item.carry_id.as_deref(), Some("carry_1"));
        assert_eq!(item.signer.as_deref(), Some("acme.example via c2pa.design"));
        assert_eq!(
            item.credential_status,
            Some(CredentialStatus::ValidUntrusted)
        );
        assert_eq!(item.actions, ["c2pa.opened", "c2pa.transcoded"]);
        assert!(item.warnings.is_empty(), "{:?}", item.warnings);
        assert_eq!(paths, ["/v1/sign/certificate", "/v1/sign"]);
        assert_eq!(signing.project, None);
        assert_eq!(signing.certificate_request, serde_json::json!({}));
        assert_eq!(signing.placeholder_hex.len(), 128);
        assert!(added <= LEAN_OVERHEAD, "{added} bytes beyond the source");
        let report = verifier
            .verify(&carried.unwrap(), "image/webp", &Options::default())
            .unwrap();
        assert_eq!(report.ingredients.len(), 1);
    }

    const LEAN_OVERHEAD: usize = 8 * 1024;

    #[test]
    fn a_hosted_carry_resolves_the_named_project_once_and_sends_it_with_both_calls() {
        let (base, server, sent) = sign_as_organization(4, "carry_p");
        let dir = scratch("hosted-project");
        let generator = carry::generate_identity("Test Generator").unwrap();
        std::fs::write(dir.join("hero.png"), signed_png(&generator)).unwrap();
        for name in ["a.webp", "b.webp"] {
            std::fs::write(
                dir.join(name),
                encoded(&picture(), image::ImageFormat::WebP),
            )
            .unwrap();
        }
        let verifier = no_trust_verifier();
        let context = Run {
            mode: Mode::Hosted(test_api(base).with_project(Some("Storefront".into()))),
            ..own_context(&verifier)
        };

        let items: Vec<Item> = ["a", "b"]
            .iter()
            .map(|name| {
                carry_one(
                    &context,
                    &dir.join("hero.png"),
                    &dir.join(format!("{name}.webp")),
                    &dir.join(format!("{name}.carried.webp")),
                )
            })
            .collect();
        let paths = server.join().unwrap();
        std::fs::remove_dir_all(&dir).ok();

        assert!(items.iter().all(|item| item.status == "carried"));
        assert_eq!(
            paths,
            [
                "/v1/projects",
                "/v1/sign/certificate",
                "/v1/sign",
                "/v1/sign"
            ]
        );
        for signing in sent.try_iter() {
            assert_eq!(signing.project.as_deref(), Some("p-1"));
            assert_eq!(
                signing.certificate_request,
                serde_json::json!({"project_id": "p-1"})
            );
        }
    }

    fn own_overhead(signed: &[u8], unsigned: &[u8], source: &[u8]) -> usize {
        let plain = encoded(&picture(), image::ImageFormat::Png);

        signed
            .len()
            .saturating_sub(unsigned.len())
            .saturating_sub(source.len().saturating_sub(plain.len()))
    }

    struct Signing {
        had_source: bool,
        derived: Vec<u8>,
        placeholder_hex: String,
        signature: Vec<u8>,
        project: Option<String>,
        certificate_request: Value,
    }

    fn sign_as_organization(
        requests: usize,
        carry_id: &'static str,
    ) -> (
        String,
        std::thread::JoinHandle<Vec<String>>,
        std::sync::mpsc::Receiver<Signing>,
    ) {
        use c2pa::Signer as _;

        let organization = carry::generate_identity("acme.example via c2pa.design").unwrap();
        let (chain_pem, key_pem) = (organization.chain_pem.clone(), organization.key_pem.clone());
        let (seen, sent) = std::sync::mpsc::channel();
        let certificate_request = Mutex::new(Value::Null);
        let (base, server) = serve(requests, move |request| {
            if request.path.ends_with("/projects") {
                return (201, r#"{"id":"p-1","name":"Storefront"}"#.to_string());
            }
            if request.path.ends_with("/sign/certificate") {
                *certificate_request.lock().unwrap() =
                    serde_json::from_slice(&request.body).unwrap_or(Value::Null);
                return (
                    200,
                    serde_json::json!({"certificate_chain": [chain_pem], "signer_name": "acme.example via c2pa.design"})
                        .to_string(),
                );
            }
            let boundary = request
                .content_type
                .split("boundary=")
                .nth(1)
                .unwrap_or_default();
            let field = |name: &str| multipart_field(&request.body, boundary, name);
            let signature = carry::local_signer(&chain_pem, &key_pem, None)
                .unwrap()
                .sign(field("tbs"))
                .unwrap();
            seen.send(Signing {
                had_source: String::from_utf8_lossy(&request.body).contains("name=\"source\""),
                derived: field("derived").to_vec(),
                placeholder_hex: String::from_utf8_lossy(field("placeholder")).into_owned(),
                signature: signature.clone(),
                project: String::from_utf8_lossy(&request.body)
                    .contains("name=\"project_id\"")
                    .then(|| String::from_utf8_lossy(field("project_id")).into_owned()),
                certificate_request: certificate_request.lock().unwrap().clone(),
            })
            .unwrap();
            (
                200,
                serde_json::json!({
                    "signature": base64::engine::general_purpose::STANDARD.encode(signature),
                    "carry_id": carry_id,
                    "signer_name": "acme.example via c2pa.design"
                })
                .to_string(),
            )
        });

        (base, server, sent)
    }

    fn unreachable_base() -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);

        format!("http://{address}/v1")
    }

    fn edit_inputs(name: &str) -> PathBuf {
        let dir = scratch(name);
        let generator = carry::generate_identity("Test Generator").unwrap();
        std::fs::write(dir.join("hero.png"), signed_png(&generator)).unwrap();
        let mut other = picture();
        other.invert();
        std::fs::write(
            dir.join("hero.webp"),
            encoded(&other.fliph(), image::ImageFormat::WebP),
        )
        .unwrap();

        dir
    }

    fn editing(context: Run<'_>) -> Run<'_> {
        Run {
            edited: true,
            ..context
        }
    }

    #[test]
    fn a_credential_adds_little_beyond_the_source_credential() {
        let dir = scratch("lean");
        let generator = carry::generate_identity("Test Generator").unwrap();
        let (source, webp) = (
            signed_png(&generator),
            encoded(&picture(), image::ImageFormat::WebP),
        );
        std::fs::write(dir.join("hero.png"), &source).unwrap();
        std::fs::write(dir.join("hero.webp"), &webp).unwrap();
        let verifier = no_trust_verifier();
        let context = own_context(&verifier);

        let carried = carry_one(
            &context,
            &dir.join("hero.png"),
            &dir.join("hero.webp"),
            &dir.join("carried.webp"),
        );
        let composed = compose_one(
            &context,
            &[dir.join("hero.png")],
            &dir.join("hero.webp"),
            &dir.join("composed.webp"),
        );
        let carried_bytes = std::fs::read(dir.join("carried.webp")).unwrap_or_default();
        let composed_bytes = std::fs::read(dir.join("composed.webp")).unwrap_or_default();
        std::fs::remove_dir_all(&dir).ok();
        let carried_added = own_overhead(&carried_bytes, &webp, &source);
        let composed_added = own_overhead(&composed_bytes, &webp, &source);

        assert_eq!(carried.status, "carried", "{:?}", carried.message);
        assert_eq!(composed.status, "composed", "{:?}", composed.message);
        assert!(carried_bytes.len() > webp.len());
        assert!(carried_added <= LEAN_OVERHEAD, "carry adds {carried_added}");
        assert!(
            composed_added <= LEAN_OVERHEAD,
            "compose adds {composed_added}"
        );
    }

    #[test]
    fn an_edit_of_the_source_is_signed_in_the_same_call() {
        let dir = edit_inputs("edit");
        let verifier = no_trust_verifier();
        let context = editing(own_context(&verifier));

        let item = carry_one(
            &context,
            &dir.join("hero.png"),
            &dir.join("hero.webp"),
            &dir.join("out.webp"),
        );
        let written = std::fs::read(dir.join("out.webp"));
        std::fs::remove_dir_all(&dir).ok();
        let items = [item];
        let value: Value = serde_json::from_str(&json_document(&items).unwrap()).unwrap();
        let report = verifier
            .verify(
                &written.unwrap(),
                "image/webp",
                &Options {
                    include_raw: true,
                    ..Options::default()
                },
            )
            .unwrap();
        let raw = serde_json::to_string(&report.raw_manifest_store).unwrap();

        assert_eq!(value["status"], "composed", "{value}");
        assert_eq!(value["actions"][0], "c2pa.opened");
        assert_eq!(value["actions"][1], "c2pa.edited");
        assert!(value["sources"][0].as_str().unwrap().ends_with("hero.png"));
        assert!(value.get("source").is_none());
        assert!(value["warnings"][0]
            .as_str()
            .unwrap()
            .contains("different_picture"));
        assert_eq!(exit_code(&items, false), 0);
        assert_eq!(report.ingredients.len(), 1);
        assert_eq!(raw.matches("parentOf").count(), 1);
        assert!(!raw.contains("componentOf"));
    }

    #[test]
    fn the_same_picture_is_a_plain_carry_even_when_an_edit_is_allowed() {
        let dir = scratch("edit-same");
        let generator = carry::generate_identity("Test Generator").unwrap();
        std::fs::write(dir.join("hero.png"), signed_png(&generator)).unwrap();
        std::fs::write(
            dir.join("hero.webp"),
            encoded(&picture(), image::ImageFormat::WebP),
        )
        .unwrap();
        let verifier = no_trust_verifier();
        let context = editing(own_context(&verifier));

        let item = carry_one(
            &context,
            &dir.join("hero.png"),
            &dir.join("hero.webp"),
            &dir.join("out.webp"),
        );
        std::fs::remove_dir_all(&dir).ok();

        assert_eq!(item.status, "carried", "{:?}", item.message);
        assert_eq!(item.actions, ["c2pa.opened", "c2pa.transcoded"]);
        assert!(item.warnings.is_empty(), "{:?}", item.warnings);
    }

    #[test]
    fn an_unsigned_source_is_refused_before_any_request_even_as_an_edit() {
        let dir = scratch("edit-unsigned");
        std::fs::write(
            dir.join("hero.png"),
            encoded(&picture(), image::ImageFormat::Png),
        )
        .unwrap();
        std::fs::write(
            dir.join("hero.webp"),
            encoded(&picture(), image::ImageFormat::WebP),
        )
        .unwrap();
        let verifier = no_trust_verifier();
        let context = editing(hosted_context(&verifier, unreachable_base()));

        let item = carry_one(
            &context,
            &dir.join("hero.png"),
            &dir.join("hero.webp"),
            &dir.join("out.webp"),
        );
        let written = dir.join("out.webp").exists();
        std::fs::remove_dir_all(&dir).ok();
        let items = [item];

        assert!(!written);
        assert_eq!(items[0].status, "refused");
        assert_eq!(items[0].rule.as_deref(), Some("source_unsigned"));
        assert!(items[0].warnings.is_empty(), "{:?}", items[0].warnings);
        assert_eq!(exit_code(&items, false), EXIT_REFUSED);
    }

    #[test]
    fn a_hosted_edit_costs_one_signing_request_and_is_sent_as_a_composite() {
        let (base, server, sent) = sign_as_organization(2, "carry_3");
        let dir = edit_inputs("hosted-edit");
        let verifier = no_trust_verifier();
        let context = editing(hosted_context(&verifier, base));

        let item = carry_one(
            &context,
            &dir.join("hero.png"),
            &dir.join("hero.webp"),
            &dir.join("out.webp"),
        );
        let paths = server.join().unwrap();
        std::fs::remove_dir_all(&dir).ok();
        let signing = sent.recv().unwrap();

        assert_eq!(item.status, "composed", "{:?}", item.message);
        assert_eq!(item.signer_mode, Some("hosted"));
        assert_eq!(item.actions, ["c2pa.opened", "c2pa.edited"]);
        assert_eq!(paths, ["/v1/sign/certificate", "/v1/sign"]);
        assert!(!signing.had_source);
    }

    #[test]
    fn a_folder_carries_the_signed_originals_and_passes_over_the_unsigned() {
        let dir = scratch("folder");
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::create_dir_all(dir.join("out")).unwrap();
        let generator = carry::generate_identity("Test Generator").unwrap();
        std::fs::write(dir.join("src/signed.png"), signed_png(&generator)).unwrap();
        std::fs::write(
            dir.join("src/plain.png"),
            encoded(&picture(), image::ImageFormat::Png),
        )
        .unwrap();
        let webp = encoded(&picture(), image::ImageFormat::WebP);
        std::fs::write(dir.join("out/signed.webp"), &webp).unwrap();
        std::fs::write(dir.join("out/plain.webp"), &webp).unwrap();
        let verifier = no_trust_verifier();
        let context = own_context(&verifier);

        let items = batch(
            &context,
            &dir.join("src"),
            &[format!("{}/out/*.webp", dir.display())],
        )
        .unwrap();
        let plain_after = std::fs::read(dir.join("out/plain.webp")).unwrap();
        std::fs::remove_dir_all(&dir).ok();
        let status = |name: &str| {
            items
                .iter()
                .find(|i| i.derived.ends_with(name))
                .map(|i| (i.status, i.rule.clone()))
        };

        assert_eq!(status("signed.webp"), Some(("carried", None)));
        assert_eq!(status("plain.webp"), Some(("unsigned", None)));
        assert_eq!(plain_after, webp);
        assert_eq!(exit_code(&items, false), 0);
        assert_eq!(exit_code(&items, true), EXIT_UNPAIRED);
    }

    #[test]
    fn a_rerun_keeps_the_signed_output_and_sends_nothing() {
        let dir = scratch("rerun");
        let generator = carry::generate_identity("Test Generator").unwrap();
        std::fs::write(dir.join("hero.png"), signed_png(&generator)).unwrap();
        std::fs::write(
            dir.join("hero.webp"),
            encoded(&picture(), image::ImageFormat::WebP),
        )
        .unwrap();
        let verifier = no_trust_verifier();
        let run = |context: &Run<'_>| {
            carry_one(
                context,
                &dir.join("hero.png"),
                &dir.join("hero.webp"),
                &dir.join("shipped.webp"),
            )
        };

        let first = run(&own_context(&verifier));
        let shipped = std::fs::read(dir.join("shipped.webp")).unwrap();
        let second = run(&hosted_context(&verifier, unreachable_base()));
        let kept = std::fs::read(dir.join("shipped.webp")).unwrap();
        std::fs::remove_dir_all(&dir).ok();

        assert_eq!(first.status, "carried", "{:?}", first.message);
        assert_eq!(second.status, "skipped", "{:?}", second.message);
        assert!(second.out.as_deref().unwrap().ends_with("shipped.webp"));
        assert!(second.warnings.is_empty(), "{:?}", second.warnings);
        assert_eq!(kept, shipped);
    }

    #[test]
    fn a_rerun_of_an_edit_and_of_a_composite_is_skipped() {
        let dir = edit_inputs("rerun-edit");
        std::fs::write(
            dir.join("part.png"),
            encoded(&picture(), image::ImageFormat::Png),
        )
        .unwrap();
        let verifier = no_trust_verifier();
        let context = editing(own_context(&verifier));
        let edit = || {
            carry_one(
                &context,
                &dir.join("hero.png"),
                &dir.join("hero.webp"),
                &dir.join("edit.webp"),
            )
        };
        let sources = [dir.join("hero.png"), dir.join("part.png")];
        let atlas = || {
            compose_one(
                &context,
                &sources,
                &dir.join("hero.webp"),
                &dir.join("atlas.webp"),
            )
        };

        let (edit_first, atlas_first) = (edit(), atlas());
        let signed = (
            std::fs::read(dir.join("edit.webp")).unwrap(),
            std::fs::read(dir.join("atlas.webp")).unwrap(),
        );
        let (edit_again, atlas_again) = (edit(), atlas());
        let after = (
            std::fs::read(dir.join("edit.webp")).unwrap(),
            std::fs::read(dir.join("atlas.webp")).unwrap(),
        );
        let fewer_sources = compose_one(
            &context,
            &sources[..1],
            &dir.join("hero.webp"),
            &dir.join("atlas.webp"),
        );
        std::fs::remove_dir_all(&dir).ok();

        assert_eq!(edit_first.status, "composed", "{:?}", edit_first.message);
        assert_eq!(atlas_first.status, "composed", "{:?}", atlas_first.message);
        assert_eq!(edit_again.status, "skipped", "{:?}", edit_again.message);
        assert_eq!(atlas_again.status, "skipped", "{:?}", atlas_again.message);
        assert_eq!(after, signed);
        assert_eq!(fewer_sources.status, "composed");
    }

    #[test]
    fn changed_pixels_are_signed_again() {
        let dir = scratch("rerun-changed");
        let generator = carry::generate_identity("Test Generator").unwrap();
        std::fs::write(dir.join("hero.png"), signed_png(&generator)).unwrap();
        std::fs::write(
            dir.join("hero.webp"),
            encoded(&picture(), image::ImageFormat::WebP),
        )
        .unwrap();
        let verifier = no_trust_verifier();
        let context = own_context(&verifier);
        let run = || {
            carry_one(
                &context,
                &dir.join("hero.png"),
                &dir.join("hero.webp"),
                &dir.join("shipped.webp"),
            )
        };

        let first = run();
        std::fs::write(
            dir.join("hero.webp"),
            encoded(&picture().brighten(3), image::ImageFormat::WebP),
        )
        .unwrap();
        let second = run();
        std::fs::remove_dir_all(&dir).ok();

        assert_eq!(first.status, "carried", "{:?}", first.message);
        assert_eq!(second.status, "carried", "{:?}", second.message);
    }

    #[test]
    fn a_local_signature_is_replaced_once_a_better_signer_is_configured() {
        let dir = scratch("rerun-upgrade");
        let generator = carry::generate_identity("Test Generator").unwrap();
        std::fs::write(dir.join("hero.png"), signed_png(&generator)).unwrap();
        std::fs::write(
            dir.join("hero.webp"),
            encoded(&picture(), image::ImageFormat::WebP),
        )
        .unwrap();
        let verifier = no_trust_verifier();
        let local = || Run {
            mode: Mode::Local { chosen: false },
            local: Mutex::new(Some(carry::generate_identity(LOCAL_NAME).unwrap())),
            identity_note: Mutex::new(None),
            ..own_context(&verifier)
        };
        let run = |context: &Run<'_>| {
            carry_one(
                context,
                &dir.join("hero.png"),
                &dir.join("hero.webp"),
                &dir.join("shipped.webp"),
            )
        };

        let first = run(&local());
        let still_local = run(&local());
        let upgraded = run(&own_context(&verifier));
        std::fs::remove_dir_all(&dir).ok();

        assert_eq!(first.status, "carried", "{:?}", first.message);
        assert_eq!(first.signer_mode, Some("local"));
        assert_eq!(still_local.status, "skipped");
        assert_eq!(upgraded.status, "carried", "{:?}", upgraded.message);
        assert_eq!(upgraded.signer.as_deref(), Some("acme.example"));
    }

    fn hosted_context<'a>(verifier: &'a Verifier, base: String) -> Run<'a> {
        Run {
            verifier,
            mode: Mode::Hosted(test_api(base)),
            tsa: None,
            force: false,
            edited: false,
            watermark: false,
            local: Mutex::new(None),
            identity_note: Mutex::new(None),
            hosted: Mutex::new(None),
            unavailable: OnceLock::new(),
        }
    }

    fn atlas_inputs(name: &str) -> (PathBuf, [PathBuf; 2]) {
        let dir = scratch(name);
        let generator = carry::generate_identity("Test Generator").unwrap();
        std::fs::write(dir.join("a.png"), signed_png(&generator)).unwrap();
        std::fs::write(
            dir.join("b.png"),
            encoded(&picture(), image::ImageFormat::Png),
        )
        .unwrap();
        std::fs::write(
            dir.join("atlas.webp"),
            encoded(&picture(), image::ImageFormat::WebP),
        )
        .unwrap();
        let sources = [dir.join("a.png"), dir.join("b.png")];

        (dir, sources)
    }

    #[test]
    fn a_hosted_composite_is_sent_without_a_source_and_passes_the_hosted_policy() {
        let (base, server, sent) = sign_as_organization(2, "carry_2");
        let (dir, sources) = atlas_inputs("hosted-compose");
        let verifier = no_trust_verifier();

        let item = compose_one(
            &hosted_context(&verifier, base),
            &sources,
            &dir.join("atlas.webp"),
            &dir.join("signed.webp"),
        );
        let paths = server.join().unwrap();
        std::fs::remove_dir_all(&dir).ok();
        let signing = sent.recv().unwrap();
        let placeholder = hex::decode(&signing.placeholder_hex).unwrap();
        let verdict = verifier.compose_check(
            &carry::ComposeInput {
                composite: &signing.derived,
                mime: "image/webp",
                placeholder: &placeholder,
                signature: &signing.signature,
            },
            &Options::default(),
        );

        assert_eq!(item.status, "composed", "{:?}", item.message);
        assert_eq!(item.signer_mode, Some("hosted"));
        assert_eq!(item.carry_id.as_deref(), Some("carry_2"));
        assert_eq!(item.signer.as_deref(), Some("acme.example via c2pa.design"));
        assert_eq!(
            item.credential_status,
            Some(CredentialStatus::ValidUntrusted)
        );
        assert_eq!(paths, ["/v1/sign/certificate", "/v1/sign"]);
        assert!(!signing.had_source);
        assert!(verdict.accepted, "{} {}", verdict.rule, verdict.detail);
    }

    #[test]
    fn a_composite_without_a_verified_domain_is_not_signed_and_does_not_end_the_run() {
        let organization = carry::generate_identity("acme.example via c2pa.design").unwrap();
        let (base, server) = serve(2, move |request| {
            if request.path.ends_with("/sign/certificate") {
                return (
                    200,
                    serde_json::json!({"certificate_chain": [organization.chain_pem]}).to_string(),
                );
            }
            (
                403,
                r#"{"error":{"code":"signing_disabled","message":"needs a verified domain","retryable":false}}"#
                    .to_string(),
            )
        });
        let (dir, sources) = atlas_inputs("hosted-compose-disabled");
        let verifier = no_trust_verifier();
        let context = hosted_context(&verifier, base);

        let item = compose_one(
            &context,
            &sources,
            &dir.join("atlas.webp"),
            &dir.join("signed.webp"),
        );
        server.join().unwrap();
        let written = dir.join("signed.webp").exists();
        std::fs::remove_dir_all(&dir).ok();

        assert!(!written);
        assert_eq!(item.status, "unavailable");
        assert_eq!(item.code.as_deref(), Some("signing_disabled"));
        assert!(item.message.unwrap().contains("needs a verified domain"));
        assert!(context.unavailable.get().is_none());
    }

    #[test]
    fn a_composite_is_signed_as_a_new_work_with_every_source_as_a_component() {
        let dir = scratch("compose");
        let generator = carry::generate_identity("Test Generator").unwrap();
        std::fs::write(dir.join("a.png"), signed_png(&generator)).unwrap();
        std::fs::write(
            dir.join("b.png"),
            encoded(&picture(), image::ImageFormat::Png),
        )
        .unwrap();
        std::fs::write(
            dir.join("atlas.webp"),
            encoded(&picture(), image::ImageFormat::WebP),
        )
        .unwrap();
        let verifier = no_trust_verifier();
        let context = own_context(&verifier);
        let sources = [dir.join("a.png"), dir.join("b.png")];

        let created = compose_one(
            &context,
            &sources,
            &dir.join("atlas.webp"),
            &dir.join("created.webp"),
        );
        let editing = Run {
            edited: true,
            ..own_context(&verifier)
        };
        let edited = compose_one(
            &editing,
            &sources,
            &dir.join("atlas.webp"),
            &dir.join("edited.webp"),
        );
        let created_bytes = std::fs::read(dir.join("created.webp"));
        let edited_bytes = std::fs::read(dir.join("edited.webp"));
        std::fs::remove_dir_all(&dir).ok();

        assert_eq!(created.status, "composed", "{:?}", created.message);
        assert_eq!(edited.status, "composed", "{:?}", edited.message);
        assert_eq!(created.signer_mode, Some("own"));
        assert_eq!(created.actions, ["c2pa.created", "c2pa.placed"]);
        assert_eq!(
            edited.actions,
            ["c2pa.opened", "c2pa.edited", "c2pa.placed"]
        );
        assert_eq!(
            created.credential_status,
            Some(CredentialStatus::ValidUntrusted)
        );
        assert!(created
            .warnings
            .iter()
            .any(|w| w.contains("1 of 2 sources")));
        let report = verifier
            .verify(
                &created_bytes.unwrap(),
                "image/webp",
                &Options {
                    include_raw: true,
                    ..Options::default()
                },
            )
            .unwrap();
        assert_eq!(report.ingredients.len(), 2);
        let raw = serde_json::to_string(&report.raw_manifest_store).unwrap();
        assert_eq!(raw.matches("componentOf").count(), 2);
        assert!(raw.contains("c2pa.created"));
        assert!(!raw.contains("c2pa.edited"));

        let edited_report = verifier
            .verify(
                &edited_bytes.unwrap(),
                "image/webp",
                &Options {
                    include_raw: true,
                    ..Options::default()
                },
            )
            .unwrap();
        let edited_raw = serde_json::to_string(&edited_report.raw_manifest_store).unwrap();
        assert_eq!(edited_raw.matches("parentOf").count(), 1);
        assert_eq!(edited_raw.matches("componentOf").count(), 1);
        assert!(edited_raw.contains("c2pa.edited"));
    }

    fn own_context(verifier: &Verifier) -> Run<'_> {
        let own = carry::generate_identity("acme.example").unwrap();
        Run {
            verifier,
            mode: Mode::Own {
                chain: own.chain_pem,
                key: own.key_pem,
            },
            tsa: None,
            force: false,
            edited: false,
            watermark: false,
            local: Mutex::new(None),
            identity_note: Mutex::new(None),
            hosted: Mutex::new(None),
            unavailable: OnceLock::new(),
        }
    }

    fn no_trust_verifier() -> Verifier {
        Verifier::new(
            &c2pa_check_core::TrustBundle::default(),
            c2pa_check_core::report::TrustSelector::None,
        )
        .unwrap()
    }

    #[test]
    fn a_different_picture_is_refused_with_a_rule_and_exit_5() {
        let dir = scratch("refused");
        let generator = carry::generate_identity("Test Generator").unwrap();
        std::fs::write(dir.join("hero.png"), signed_png(&generator)).unwrap();
        let mut other = picture();
        other.invert();
        std::fs::write(
            dir.join("hero.webp"),
            encoded(&other.fliph(), image::ImageFormat::WebP),
        )
        .unwrap();
        let verifier = no_trust_verifier();
        let context = own_context(&verifier);

        let item = carry_one(
            &context,
            &dir.join("hero.png"),
            &dir.join("hero.webp"),
            &dir.join("out.webp"),
        );
        let written = dir.join("out.webp").exists();
        std::fs::remove_dir_all(&dir).ok();
        let items = [item];
        let value: Value = serde_json::from_str(&json_document(&items).unwrap()).unwrap();

        assert!(!written);
        assert_eq!(value["status"], "refused");
        assert_eq!(value["rule"], "different_picture");
        assert!(value["message"].as_str().unwrap().contains("PDQ distance"));
        assert!(value["source"].as_str().unwrap().ends_with("hero.png"));
        assert!(value["derived"].as_str().unwrap().ends_with("hero.webp"));
        assert!(value.get("output").is_none());
        assert!(value.get("signer_mode").is_none());
        assert!(value.get("outcome").is_none());
        assert_eq!(exit_code(&items, false), EXIT_REFUSED);
        assert_eq!(EXIT_REFUSED, 5);
    }

    #[test]
    fn a_refusal_with_the_local_key_reports_no_signer_warning() {
        let dir = edit_inputs("refused-local");
        let verifier = no_trust_verifier();
        let context = Run {
            mode: Mode::Local { chosen: false },
            local: Mutex::new(Some(carry::generate_identity(LOCAL_NAME).unwrap())),
            identity_note: Mutex::new(None),
            ..own_context(&verifier)
        };

        let item = carry_one(
            &context,
            &dir.join("hero.png"),
            &dir.join("hero.webp"),
            &dir.join("out.webp"),
        );
        std::fs::remove_dir_all(&dir).ok();

        assert_eq!(item.status, "refused");
        assert_eq!(item.rule.as_deref(), Some("different_picture"));
        assert!(item.warnings.is_empty(), "{:?}", item.warnings);
    }

    #[test]
    fn a_rejected_key_signs_nothing_and_is_asked_about_once_for_a_whole_folder() {
        let (base, server) = serve(1, |_| {
            (
                401,
                r#"{"error":{"code":"unauthorized","message":"unknown key","retryable":false}}"#
                    .to_string(),
            )
        });
        let dir = scratch("rejected-key");
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::create_dir_all(dir.join("out")).unwrap();
        let generator = carry::generate_identity("Test Generator").unwrap();
        let webp = encoded(&picture(), image::ImageFormat::WebP);
        for name in ["a", "b", "c"] {
            std::fs::write(dir.join(format!("src/{name}.png")), signed_png(&generator)).unwrap();
            std::fs::write(dir.join(format!("out/{name}.webp")), &webp).unwrap();
        }
        let verifier = no_trust_verifier();

        let items = batch(
            &hosted_context(&verifier, base),
            &dir.join("src"),
            &[format!("{}/out/*.webp", dir.display())],
        )
        .unwrap();
        let paths = server.join().unwrap();
        let untouched = ["a", "b", "c"]
            .iter()
            .all(|name| std::fs::read(dir.join(format!("out/{name}.webp"))).unwrap() == webp);
        std::fs::remove_dir_all(&dir).ok();
        let value: Value = serde_json::from_str(&json_document(&items).unwrap()).unwrap();

        assert!(untouched);
        assert_eq!(paths, ["/v1/sign/certificate"]);
        assert_eq!(items.len(), 3);
        for report in value.as_array().unwrap() {
            assert_eq!(report["status"], "unavailable");
            assert_eq!(report["code"], "unauthorized");
            assert!(report["message"].as_str().unwrap().contains("unknown key"));
            assert!(report.get("signer_mode").is_none());
            assert!(report.get("output").is_none());
        }
        assert_eq!(exit_code(&items, false), EXIT_UNAVAILABLE);
    }

    #[test]
    fn an_unreachable_signer_leaves_the_file_as_it_was() {
        let dir = edit_inputs("unreachable");
        let verifier = no_trust_verifier();
        let before = std::fs::read(dir.join("hero.webp")).unwrap();

        let item = carry_one(
            &hosted_context(&verifier, unreachable_base()),
            &dir.join("hero.png"),
            &dir.join("hero.webp"),
            &dir.join("hero.webp"),
        );
        let after = std::fs::read(dir.join("hero.webp")).unwrap();
        std::fs::remove_dir_all(&dir).ok();

        assert_eq!(item.status, "unavailable");
        assert_eq!(item.code.as_deref(), Some(CODE_UNREACHABLE));
        assert_eq!(after, before);
    }

    #[test]
    fn a_file_signed_in_place_with_the_local_key_is_signed_again_by_the_configured_signer() {
        let dir = scratch("in-place-upgrade");
        let generator = carry::generate_identity("Test Generator").unwrap();
        std::fs::write(dir.join("hero.png"), signed_png(&generator)).unwrap();
        std::fs::write(
            dir.join("hero.webp"),
            encoded(&picture(), image::ImageFormat::WebP),
        )
        .unwrap();
        let verifier = no_trust_verifier();
        let in_place = |context: &Run<'_>| {
            carry_one(
                context,
                &dir.join("hero.png"),
                &dir.join("hero.webp"),
                &dir.join("hero.webp"),
            )
        };
        let local = Run {
            mode: Mode::Local { chosen: true },
            local: Mutex::new(Some(carry::generate_identity(LOCAL_NAME).unwrap())),
            ..own_context(&verifier)
        };

        let first = in_place(&local);
        let same_signer = in_place(&local);
        let upgraded = in_place(&own_context(&verifier));
        let settled = in_place(&own_context(&verifier));
        let report = verifier
            .verify(
                &std::fs::read(dir.join("hero.webp")).unwrap(),
                "image/webp",
                &Options::default(),
            )
            .unwrap();
        std::fs::remove_dir_all(&dir).ok();

        assert_eq!(first.status, "carried", "{:?}", first.message);
        assert!(first.warnings.is_empty(), "{:?}", first.warnings);
        assert_eq!(same_signer.status, "skipped");
        assert_eq!(upgraded.status, "carried", "{:?}", upgraded.message);
        assert_eq!(upgraded.signer.as_deref(), Some("acme.example"));
        assert_eq!(settled.status, "skipped");
        assert_eq!(report.credential.status, CredentialStatus::ValidUntrusted);
        assert_eq!(report.ingredients.len(), 1);
    }

    #[test]
    fn a_local_key_warning_waits_for_the_first_file_signed_with_that_key() {
        let dir = scratch("identity");
        let verifier = no_trust_verifier();
        let run = |dir: Option<&Path>| {
            let context = Run {
                mode: Mode::Local { chosen: false },
                ..own_context(&verifier)
            };
            let (_, note) = load_or_create_identity(dir).ok()?;
            *context.identity_note.lock().ok()? = Some(note);
            let settled = |status: &'static str, mode: Option<&'static str>, result| {
                let mut report = item(status);
                report.signer_mode = mode;
                settle(&context, report, result).warnings
            };

            Some([
                settled(
                    "",
                    None,
                    Err(Failure::Refused(None, "not the same picture".into())),
                ),
                settled("", None, Err(Failure::Error(anyhow!("disk full")))),
                settled("carried", Some("own"), Ok(())),
                settled("composed", Some(MODE_LOCAL), Ok(())),
                settled("carried", Some(MODE_LOCAL), Ok(())),
            ])
        };

        let one_time = run(None);
        let created = run(Some(&dir));
        let reused = run(Some(&dir));
        std::fs::remove_dir_all(&dir).ok();
        let note_of = |warnings: Option<[Vec<String>; 5]>| {
            let [refused, failed, other_signer, first_local, second_local] = warnings?;

            (refused.is_empty()
                && failed.is_empty()
                && other_signer.is_empty()
                && second_local.is_empty())
            .then_some(first_local)
        };

        assert_eq!(
            note_of(one_time),
            Some(vec![format!(
                "signed with a one-time key that was not saved; {SIGNER_HINT}"
            )])
        );
        assert_eq!(
            note_of(created),
            Some(vec![format!(
                "created a local signing key in {}; {SIGNER_HINT}",
                dir.display()
            )])
        );
        assert_eq!(
            note_of(reused),
            Some(vec![format!(
                "signed with the local key in {}; {SIGNER_HINT}",
                dir.display()
            )])
        );
    }

    #[test]
    fn a_carried_file_reports_output_signer_and_credential_status_in_json() {
        let dir = scratch("carried-json");
        let generator = carry::generate_identity("Test Generator").unwrap();
        std::fs::write(dir.join("hero.png"), signed_png(&generator)).unwrap();
        std::fs::write(
            dir.join("hero.webp"),
            encoded(&picture(), image::ImageFormat::WebP),
        )
        .unwrap();
        let verifier = no_trust_verifier();
        let context = own_context(&verifier);

        let item = carry_one(
            &context,
            &dir.join("hero.png"),
            &dir.join("hero.webp"),
            &dir.join("out.webp"),
        );
        std::fs::remove_dir_all(&dir).ok();
        let items = [item];
        let value: Value = serde_json::from_str(&json_document(&items).unwrap()).unwrap();

        assert_eq!(value["status"], "carried", "{value}");
        assert!(value["output"].as_str().unwrap().ends_with("out.webp"));
        assert_eq!(value["signer_mode"], "own");
        assert_eq!(value["signer"], "acme.example");
        assert_eq!(value["credential_status"], "valid_untrusted");
        assert_eq!(value["distance"], 0);
        assert_eq!(value["actions"][0], "c2pa.opened");
        assert_eq!(exit_code(&items, false), 0);
    }

    #[test]
    fn compose_rejects_too_many_sources_before_reading_any() {
        let verifier = no_trust_verifier();
        let context = own_context(&verifier);
        let sources = vec![PathBuf::from("/nonexistent/a.png"); MAX_COMPOSE_SOURCES + 1];

        let item = compose_one(
            &context,
            &sources,
            Path::new("/nonexistent/atlas.png"),
            Path::new("/nonexistent/out.png"),
        );

        assert_eq!(item.status, "error");
        assert!(item.message.unwrap().contains("at most"));
    }

    #[test]
    fn compose_reports_a_missing_source_as_an_error() {
        let verifier = no_trust_verifier();
        let context = own_context(&verifier);

        let item = compose_one(
            &context,
            &[PathBuf::from("/nonexistent/a.png")],
            Path::new("/nonexistent/atlas.png"),
            Path::new("/nonexistent/out.png"),
        );

        assert_eq!(item.status, "error");
        assert!(item.message.unwrap().contains("reading /nonexistent/a.png"));
    }

    #[test]
    fn media_larger_than_the_cap_is_not_read() {
        let dir = scratch("oversized");
        let path = dir.join("big.png");
        std::fs::File::create(&path)
            .unwrap()
            .set_len(MAX_MEDIA_BYTES + 1)
            .unwrap();
        let small = dir.join("small.png");
        std::fs::write(&small, b"png").unwrap();

        let big = read_media(&path);
        let ok = read_media(&small);
        std::fs::remove_dir_all(&dir).ok();

        assert!(big.unwrap_err().to_string().contains("byte limit"));
        assert_eq!(ok.unwrap(), b"png");
    }

    #[test]
    fn the_json_report_names_status_rule_message_source_and_output() {
        let items = vec![Item {
            derived: "hero.webp".into(),
            source: Some("hero.png".into()),
            out: Some("hero.webp".into()),
            status: "refused",
            rule: Some("different_picture".into()),
            message: Some("not the same picture".into()),
            ..Item::default()
        }];
        let value: Value = serde_json::from_str(&json_document(&items).unwrap()).unwrap();

        assert_eq!(value["status"], "refused");
        assert_eq!(value["rule"], "different_picture");
        assert_eq!(value["message"], "not the same picture");
        assert_eq!(value["source"], "hero.png");
        assert_eq!(value["output"], "hero.webp");
        assert_eq!(exit_code(&items, false), 5);
    }

    fn watermarked(
        base: &str,
        image: &[u8],
        mime: &str,
    ) -> Result<(Vec<u8>, carry::SoftBinding), Failure> {
        let verifier = no_trust_verifier();

        embed_watermark(
            &hosted_context(&verifier, base.into()),
            &test_api(base.into()),
            image,
            mime,
        )
    }

    #[test]
    fn a_watermark_is_embedded_by_the_api_and_returned_as_a_soft_binding() {
        let (base, server) = crate::test_server::serve_raw(1, |request| {
            assert!(request.path.ends_with("/assets/watermark"));
            assert_eq!(request.authorization, "Bearer c2pa_live_key");
            (
                200,
                "Content-Type: application/octet-stream\r\nX-Watermark-Id: 1abcdef012345678\r\nX-Watermark-Algorithm: com.adobe.trustmark.C\r\n".into(),
                [b"marked:".as_slice(), &request.body].concat(),
            )
        });

        let Ok((bytes, binding)) = watermarked(&base, b"png", "image/png") else {
            panic!("the watermark was not embedded");
        };

        assert_eq!(bytes, b"marked:png");
        assert_eq!(binding.algorithm, "com.adobe.trustmark.C");
        assert_eq!(binding.value, "1abcdef012345678");
        server.join().unwrap();
    }

    #[test]
    fn a_watermark_refusal_or_a_missing_identifier_is_an_error() {
        let (base, server) = crate::test_server::serve_raw(2, |request| {
            if request.body == b"refuse" {
                (
                    415,
                    "Content-Type: application/json\r\n".into(),
                    br#"{"error":{"code":"watermark_unsupported"}}"#.to_vec(),
                )
            } else {
                (
                    200,
                    "Content-Type: application/octet-stream\r\n".into(),
                    b"marked".to_vec(),
                )
            }
        });

        let refused = watermarked(&base, b"refuse", "image/png");
        let missing = watermarked(&base, b"plain", "image/png");

        assert!(failure_text(refused).contains("415"));
        assert!(failure_text(missing).contains("no identifier"));
        server.join().unwrap();
    }

    fn failure_text<T>(result: Result<T, Failure>) -> String {
        match result {
            Ok(_) => panic!("the request should have failed"),
            Err(Failure::Refused(_, message)) => message,
            Err(Failure::Error(err)) => err.to_string(),
            Err(Failure::Unavailable(reason)) => reason.message,
        }
    }

    #[test]
    fn a_type_that_cannot_carry_a_watermark_is_refused_before_any_request() {
        let failure = watermarked("http://127.0.0.1:9", b"gif", "image/gif");

        assert!(
            matches!(failure, Err(Failure::Refused(Some(rule), _)) if rule == "watermark_unsupported")
        );
    }
}

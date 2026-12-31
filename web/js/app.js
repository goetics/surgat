import {
  formatOpenSSHEd25519Pubkey,
  parseOpenSSHEd25519PrivateKey,
  signOpenSSHEd25519Cert,
} from "./ssh_cert.js";
import { createLogPoller } from "./stream.js";
import { clearVault, getVaultMetadata, unwrapVault, wrapVault } from "./vault.js";
import { authenticatePasskey, registerPasskey } from "./webauthn.js";

const $ = (id) => document.getElementById(id);

let publicConfig = null;
let selectedJobId = null;
let detailRequestSeq = 0;
let activeStream = null;

async function apiJson(path, options = {}) {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json", ...(options.headers ?? {}) },
    ...options,
  });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) {
    const detail = typeof body.detail === "object" ? JSON.stringify(body.detail) : body.detail;
    throw new Error(`${res.status} ${detail ?? res.statusText}`);
  }
  return body;
}

function setTab(name) {
  const isJobs = name === "jobs";
  $("view-jobs").hidden = !isJobs;
  $("view-vault").hidden = isJobs;
  $("tab-jobs").classList.toggle("active", isJobs);
  $("tab-vault").classList.toggle("active", !isJobs);
}

$("tab-jobs").addEventListener("click", () => setTab("jobs"));
$("tab-vault").addEventListener("click", () => setTab("vault"));

async function refreshVaultStatus() {
  const meta = await getVaultMetadata();
  if (!meta) {
    $("vault-status").textContent = "No local vault stored in IndexedDB.";
    $("approve-pass-field").hidden = true;
    return null;
  }
  $("vault-status").textContent =
    `Vault ready (mode=${meta.mode}, saved=${meta.createdAt})\nCA pubkey: ${meta.caPubkeySsh}`;
  $("approve-pass-field").hidden = meta.mode !== "passphrase";
  return meta;
}

function closeStream() {
  activeStream?.close();
  activeStream = null;
}

function attachStream(jobId, initialState = null) {
  closeStream();
  const box = $("detail-logs");
  box.textContent = "Waiting for output…";
  let initialRender = true;
  const stream = createLogPoller({
    url: `/api/jobs/${encodeURIComponent(jobId)}/logs`,
    maxLines: 300,
    intervalMs: 1000,
    initialState,
    onRender(text) {
      const nearBottom = box.scrollHeight - box.scrollTop - box.clientHeight <= 32;
      box.textContent = text;
      if (initialRender || nearBottom) box.scrollTop = box.scrollHeight;
      initialRender = false;
    },
    onState() {
      if (selectedJobId === jobId) loadJobDetail(jobId, false);
      refreshJobs();
    },
    onClose() {
      // A synchronous close during construction precedes initialization of stream.
      if (activeStream !== null && activeStream === stream) activeStream = null;
    },
  });
  activeStream = stream.isClosed() ? null : stream;
}

function parseOnlyInput(raw) {
  return raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

async function repinJobWithOnly(job, onlyList) {
  $("approve-msg").hidden = false;
  $("approve-msg").textContent = "Creating target-bound job…";
  try {
    const nextJob = await apiJson("/api/jobs", {
      method: "POST",
      body: JSON.stringify({
        scope: job.scope,
        ref: job.commit_sha,
        only: onlyList,
      }),
    });
    $("approve-msg").hidden = true;
    await refreshJobs();
    await loadJobDetail(nextJob.job_id, true);
  } catch (err) {
    $("approve-msg").textContent = `Target update failed: ${err.message}`;
  }
}

function renderOnlyControls(job) {
  const box = $("detail-only-box");
  const note = $("detail-only-note");
  const actions = $("detail-only-actions");
  const chips = $("detail-only-chips");
  actions.innerHTML = "";
  chips.innerHTML = "";

  if (job.state !== "PENDING_CHECK") {
    box.hidden = true;
    return;
  }

  const currentOnly = job.only ?? [];
  const suggested = job.suggested_only ?? [];
  const available = job.available_targets ?? [];
  if (!currentOnly.length && !suggested.length && !available.length) {
    box.hidden = true;
    return;
  }

  box.hidden = false;
  const activeLabel = currentOnly.length ? currentOnly.join(", ") : "full scope (all)";
  let noteText = `Targets: ${activeLabel}`;
  if (job.has_shared_changes) {
    noteText += " — shared files changed; full scope recommended.";
  } else if (suggested.length) {
    noteText += ` — changed in push: ${suggested.join(", ")}.`;
  }
  note.textContent = noteText;

  if (suggested.length && JSON.stringify(currentOnly) !== JSON.stringify(suggested)) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "secondary";
    btn.textContent = `Run Only Changed (${suggested.join(", ")})`;
    btn.addEventListener("click", () => repinJobWithOnly(job, suggested));
    actions.appendChild(btn);
  }

  if (currentOnly.length) {
    const btnFull = document.createElement("button");
    btnFull.type = "button";
    btnFull.className = "secondary";
    btnFull.textContent = "Switch to Full Scope";
    btnFull.addEventListener("click", () => repinJobWithOnly(job, []));
    actions.appendChild(btnFull);
  }

  if (available.length) {
    const selected = new Set(currentOnly);
    for (const target of available) {
      const chip = document.createElement("button");
      chip.type = "button";
      chip.className = "chip" + (selected.has(target) ? " selected" : "");
      chip.textContent = target;
      chip.addEventListener("click", () => {
        if (selected.has(target)) {
          selected.delete(target);
          chip.classList.remove("selected");
        } else {
          selected.add(target);
          chip.classList.add("selected");
        }
      });
      chips.appendChild(chip);
    }
    const applyBtn = document.createElement("button");
    applyBtn.type = "button";
    applyBtn.className = "secondary";
    applyBtn.textContent = "Pin Selected Targets";
    applyBtn.addEventListener("click", () => repinJobWithOnly(job, Array.from(selected).sort()));
    actions.appendChild(applyBtn);
  }
}

async function loadJobDetail(jobId, reattachStream = true) {
  const reqSeq = ++detailRequestSeq;
  selectedJobId = jobId;
  window.location.hash = `#/jobs/${jobId}`;
  try {
    const job = await apiJson(`/api/jobs/${encodeURIComponent(jobId)}`);
    if (reqSeq !== detailRequestSeq || selectedJobId !== jobId) return;
    $("job-detail-card").hidden = false;
    const onlySuffix = job.only && job.only.length ? ` [only=${job.only.join(",")}]` : "";
    $("detail-title").textContent = `${job.scope}${onlySuffix} @ ${job.commit_short}`;
    $("detail-state").textContent = job.state;
    $("detail-meta").textContent =
      `Job ${job.job_id} | ${job.repo} (${job.branch}) | ${job.author || "operator"}\n` +
      `${job.commit_message || "(no commit message)"}` +
      (job.error ? `\nError: ${job.error}` : "");

    const warnBanner = $("detail-self-update-warn");
    if (job.diff_summary && job.diff_summary.self_update_pending) {
      const selfSvc = (publicConfig && publicConfig.self_service) || "surgat";
      warnBanner.hidden = false;
      warnBanner.textContent =
        `Pending self-update for '${selfSvc}' was skipped. ` +
        `Apply from dev: ansible-playbook site.yml -l nas -e only=${selfSvc}`;
    } else {
      warnBanner.hidden = true;
    }

    renderOnlyControls(job);

    if (job.diff_summary) {
      $("detail-diff-box").hidden = false;
      $("detail-plan-hash").textContent =
        `plan_hash: ${job.plan_hash} | changed=${job.diff_summary.changed} ok=${job.diff_summary.ok} failed=${job.diff_summary.failed}`;
      $("detail-diff-excerpt").textContent = job.diff_summary.excerpt || "(no diff changes)";
    } else {
      $("detail-diff-box").hidden = true;
    }

    const canApprove =
      Boolean(job.active_stage) &&
      (job.state === "PENDING_CHECK" || job.state === "AWAITING_APPLY");
    $("approve-form").hidden = !canApprove;
    if (canApprove) {
      $("btn-approve").textContent =
        job.state === "PENDING_CHECK"
          ? "Approve Stage 1 (Check --diff)"
          : "Approve Stage 2 (Apply)";
      await refreshVaultStatus();
      if (reqSeq !== detailRequestSeq || selectedJobId !== jobId) return;
    }

    if (reattachStream) {
      attachStream(jobId, job.state);
    }
  } catch (err) {
    if (reqSeq !== detailRequestSeq || selectedJobId !== jobId) return;
    $("approve-msg").hidden = false;
    $("approve-msg").textContent = `Error loading job: ${err.message}`;
  }
}

async function refreshJobs() {
  try {
    const jobs = await apiJson("/api/jobs");
    const container = $("jobs-list");
    if (!jobs.length) {
      container.textContent = "No jobs in RAM (push to Forgejo or trigger manually above).";
      return;
    }
    container.innerHTML = "";
    for (const job of jobs) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "job-item";

      const left = document.createElement("span");
      const strong = document.createElement("strong");
      const onlyBadge = job.only && job.only.length ? ` [${job.only.join(",")}]` : "";
      strong.textContent = `${job.scope}${onlyBadge}`;
      const code = document.createElement("code");
      code.textContent = job.commit_short;
      left.append(
        strong,
        document.createTextNode(" @ "),
        code,
        document.createTextNode(` — ${job.commit_message || "(manual)"}`),
      );

      const badge = document.createElement("span");
      badge.className = "badge";
      badge.textContent = job.state;

      btn.append(left, badge);
      btn.addEventListener("click", () => loadJobDetail(job.job_id, true));
      container.appendChild(btn);
    }
  } catch (err) {
    $("jobs-list").textContent = `Failed to load jobs: ${err.message}`;
  }
}

$("btn-refresh").addEventListener("click", refreshJobs);

$("btn-trigger").addEventListener("click", async () => {
  $("trigger-status").hidden = false;
  $("trigger-status").textContent = "Fetching remote ref…";
  try {
    const onlyList = parseOnlyInput($("trigger-only").value);
    const job = await apiJson("/api/jobs", {
      method: "POST",
      body: JSON.stringify({
        scope: $("trigger-scope").value,
        ref: $("trigger-ref").value.trim() || null,
        only: onlyList.length ? onlyList : null,
      }),
    });
    $("trigger-status").textContent = `Created job ${job.job_id} pinned to ${job.commit_short}`;
    await refreshJobs();
    await loadJobDetail(job.job_id, true);
  } catch (err) {
    $("trigger-status").textContent = `Trigger failed: ${err.message}`;
  }
});

$("approve-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  if (!selectedJobId) return;
  $("approve-msg").hidden = false;
  $("approve-msg").textContent = "Loading active stage challenge…";
  try {
    const meta = await getVaultMetadata();
    if (!meta) throw new Error("No local vault found. Set up Vault & Passkeys first.");

    const job = await apiJson(`/api/jobs/${encodeURIComponent(selectedJobId)}`);
    if (!job.active_stage || !job.active_stage.auth_options) {
      throw new Error("Job is no longer awaiting approval or no passkeys are enrolled.");
    }

    $("approve-msg").textContent = "Prompting Face ID / Passkey…";
    const prfSalt = meta.mode === "prf" ? meta.prfSalt : null;
    const { assertion, prfOutput } = await authenticatePasskey(
      job.active_stage.auth_options,
      prfSalt,
    );

    $("approve-msg").textContent = "Unwrapping local vault & signing ephemeral SSH cert…";
    const secrets = await unwrapVault({
      prfSecret: prfOutput,
      passphrase: meta.mode === "passphrase" ? $("approve-passphrase").value : null,
    });

    const policy = publicConfig.cert_policy;
    const nowSec = Math.floor(Date.now() / 1000);
    const ttl = Math.min(900, policy.max_ttl_seconds);
    const backdate = Math.min(30, Math.floor(ttl / 4));
    const validAfter = nowSec - backdate;
    const validBefore = validAfter + ttl;

    const { certLine } = await signOpenSSHEd25519Cert({
      caPrivateKeyPem: secrets.sshCaPrivkeyPem,
      userPublicKeySsh: job.active_stage.ephemeral_pubkey_ssh,
      keyId: `surgat-${job.job_id}-${job.active_stage.stage}`,
      principals: [policy.principal],
      validAfter,
      validBefore,
      sourceAddress: policy.source_address,
      serial: nowSec,
    });

    $("approve-msg").textContent = "Submitting approval…";
    await apiJson(`/api/jobs/${encodeURIComponent(job.job_id)}/approve`, {
      method: "POST",
      body: JSON.stringify({
        stage: job.active_stage.stage,
        assertion,
        ssh_cert: certLine,
        age_key: secrets.sopsAgeKey,
        plan_hash: job.plan_hash,
      }),
    });
    $("approve-passphrase").value = "";
    $("approve-msg").textContent = `Approved ${job.active_stage.stage}; streaming output…`;
    await loadJobDetail(job.job_id, true);
    await refreshJobs();
  } catch (err) {
    $("approve-msg").textContent = `Approval failed: ${err.message}`;
  }
});

$("btn-cancel-job").addEventListener("click", async () => {
  if (!selectedJobId) return;
  try {
    await apiJson(`/api/jobs/${encodeURIComponent(selectedJobId)}/cancel`, { method: "POST" });
    await loadJobDetail(selectedJobId, false);
    await refreshJobs();
  } catch (err) {
    $("approve-msg").hidden = false;
    $("approve-msg").textContent = `Cancel failed: ${err.message}`;
  }
});

$("btn-enroll").addEventListener("click", async () => {
  $("enroll-status").textContent = "Starting passkey enrollment…";
  try {
    const enrollToken = $("enroll-token").value.trim();
    const label = $("enroll-label").value.trim() || null;
    if (!enrollToken) throw new Error("Enter a one-time token from `surgat enroll-token`.");
    const opts = await apiJson("/api/webauthn/register/options", {
      method: "POST",
      body: JSON.stringify({ enroll_token: enrollToken, label }),
    });
    const { credential, prfSupported } = await registerPasskey(opts);
    const res = await apiJson("/api/webauthn/register/verify", {
      method: "POST",
      body: JSON.stringify({
        enroll_token: enrollToken,
        credential,
        prf_supported: prfSupported,
      }),
    });
    $("enroll-token").value = "";
    $("enroll-status").textContent =
      `Enrolled passkey '${res.label}' (PRF supported: ${res.prf_supported ? "YES" : "NO"}).`;
    await loadConfig();
  } catch (err) {
    $("enroll-status").textContent = `Enrollment failed: ${err.message}`;
  }
});

function readVaultInputs() {
  const sshCaPrivkeyPem = $("vault-ca-pem").value.trim();
  const sopsAgeKey = $("vault-age-key").value.trim();
  if (!sshCaPrivkeyPem || !sopsAgeKey) {
    throw new Error("Paste both your SSH CA private key PEM and SOPS Age secret key.");
  }
  const { pub32 } = parseOpenSSHEd25519PrivateKey(sshCaPrivkeyPem);
  const caPubkeySsh = formatOpenSSHEd25519Pubkey(pub32, "surgat-ca");
  return { sshCaPrivkeyPem, sopsAgeKey, caPubkeySsh };
}

$("btn-wrap-prf").addEventListener("click", async () => {
  $("vault-status").textContent = "Prompting Face ID for PRF secret…";
  try {
    const { sshCaPrivkeyPem, sopsAgeKey, caPubkeySsh } = readVaultInputs();
    const prfSalt = new Uint8Array(32);
    crypto.getRandomValues(prfSalt);
    const dummyChallenge = new Uint8Array(32);
    crypto.getRandomValues(dummyChallenge);

    const { prfOutput } = await authenticatePasskey(
      {
        rpId: publicConfig.rp_id,
        challenge: btoa(String.fromCharCode(...dummyChallenge))
          .replace(/\+/g, "-")
          .replace(/\//g, "_")
          .replace(/=+$/g, ""),
        userVerification: "required",
      },
      prfSalt,
    );
    if (!prfOutput) {
      throw new Error("Passkey did not return PRF output. Use 'Wrap with Passphrase' instead.");
    }
    await wrapVault({ sshCaPrivkeyPem, sopsAgeKey, caPubkeySsh, prfSecret: prfOutput, prfSalt });
    $("vault-ca-pem").value = "";
    $("vault-age-key").value = "";
    await refreshVaultStatus();
  } catch (err) {
    $("vault-status").textContent = `PRF wrap failed: ${err.message}`;
  }
});

$("btn-wrap-pass").addEventListener("click", async () => {
  $("vault-status").textContent = "Encrypting vault with PBKDF2-SHA256 (600k)…";
  try {
    const { sshCaPrivkeyPem, sopsAgeKey, caPubkeySsh } = readVaultInputs();
    const passphrase = $("vault-passphrase").value;
    if (passphrase.length < 8) throw new Error("Passphrase must be at least 8 characters.");
    await wrapVault({ sshCaPrivkeyPem, sopsAgeKey, caPubkeySsh, passphrase });
    $("vault-ca-pem").value = "";
    $("vault-age-key").value = "";
    $("vault-passphrase").value = "";
    await refreshVaultStatus();
  } catch (err) {
    $("vault-status").textContent = `Passphrase wrap failed: ${err.message}`;
  }
});

$("btn-wipe-vault").addEventListener("click", async () => {
  await clearVault();
  await refreshVaultStatus();
});

async function loadConfig() {
  publicConfig = await apiJson("/api/config/public");
  $("repo-badge").textContent = publicConfig.repo;
  $("server-meta").textContent =
    `RP: ${publicConfig.rp_id} | Passkeys: ${publicConfig.passkeys_count} | ` +
    `CA: ${publicConfig.cert_policy.ca_fingerprint_sha256}`;

  const sel = $("trigger-scope");
  sel.innerHTML = "";
  for (const s of publicConfig.scopes) {
    const opt = document.createElement("option");
    opt.value = s;
    opt.textContent = s;
    if (s === publicConfig.default_scope) opt.selected = true;
    sel.appendChild(opt);
  }
}

async function boot() {
  if ("serviceWorker" in navigator) {
    navigator.serviceWorker
      .getRegistrations()
      .then((regs) => Promise.all(regs.map((r) => r.unregister())))
      .catch(() => {});
  }
  await loadConfig();
  await refreshVaultStatus();
  await refreshJobs();

  const match = window.location.hash.match(/^#\/jobs\/([^/]+)$/);
  if (match) {
    await loadJobDetail(decodeURIComponent(match[1]), true);
  }
}

boot().catch((err) => {
  $("server-meta").textContent = `Boot error: ${err.message}`;
});

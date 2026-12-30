import {
  auditEventView,
  deriveSessionView,
  describeError,
  isValidUuid,
  memberRowView,
  shortId,
  tokenSubjectForDisplay,
} from "./view-model.js";

const TOKEN_STORAGE_KEY = "relaydesk.token";
const LAST_DEV_USER_KEY = "relaydesk.lastDevUserId";

const $ = (id) => document.getElementById(id);

const state = {
  token: sessionStorage.getItem(TOKEN_STORAGE_KEY) || "",
  me: null,
  sessionView: null,
  selectedOrgId: null,
  members: [],
  orgRequestSeq: 0,
};

// Build DOM nodes with textContent only: untrusted strings never touch HTML.
function el(tag, { className, text, ...attrs } = {}, children = []) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  for (const [key, value] of Object.entries(attrs)) {
    if (value === undefined || value === null || value === false) continue;
    if (value === true) node.setAttribute(key, "");
    else node.setAttribute(key, String(value));
  }
  for (const child of children) {
    if (child !== null && child !== undefined) node.append(child);
  }
  return node;
}

function setBanner(kind, message) {
  const banner = $("banner");
  if (!message) {
    banner.hidden = true;
    banner.textContent = "";
    banner.removeAttribute("data-kind");
    return;
  }
  banner.dataset.kind = kind;
  banner.textContent = message;
  banner.hidden = false;
}

async function apiFetch(path, { method = "GET", body } = {}) {
  const headers = {};
  if (state.token) headers.authorization = `Bearer ${state.token}`;
  if (body !== undefined) headers["content-type"] = "application/json";

  const response = await fetch(path, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    cache: "no-store",
  });

  let data = null;
  try {
    data = await response.json();
  } catch {
    // Non-JSON response (should not happen for API routes).
  }

  if (!response.ok) {
    const code = data && typeof data.error === "string" ? data.error : undefined;
    const error = new Error(describeError(response.status, code));
    error.status = response.status;
    error.code = code;
    throw error;
  }
  return data;
}

function saveToken(token) {
  state.token = token;
  if (token) sessionStorage.setItem(TOKEN_STORAGE_KEY, token);
  else sessionStorage.removeItem(TOKEN_STORAGE_KEY);
}

function signOut(message) {
  state.orgRequestSeq += 1;
  saveToken("");
  state.me = null;
  state.sessionView = null;
  state.selectedOrgId = null;
  state.members = [];
  $("whoami-chip").hidden = true;
  $("sign-out-btn").hidden = true;
  $("workspace-section").hidden = true;
  $("auth-section").hidden = false;
  if (message) setBanner("info", message);
}

async function handleAuthFailure(err) {
  if (err.status === 401) {
    signOut(describeError(401, "unauthorized"));
    return true;
  }
  return false;
}

async function enterWorkspace(message, kind = "success") {
  if (!state.token) return;
  try {
    state.me = await apiFetch("/api/me");
  } catch (err) {
    if (await handleAuthFailure(err)) return;
    setBanner("error", err.message);
    return;
  }

  state.sessionView = deriveSessionView(state.me);
  $("auth-section").hidden = true;
  $("workspace-section").hidden = false;

  const unprovisioned = !state.sessionView.user;
  $("unprovisioned-card").hidden = !unprovisioned;
  $("provisioned-layout").hidden = unprovisioned;

  if (unprovisioned) {
    $("whoami-chip").textContent = "Unprovisioned subject";
    $("whoami-chip").hidden = false;
    $("sign-out-btn").hidden = false;
    $("unprovisioned-sub").textContent = tokenSubjectForDisplay(state.token) ?? "unknown";
    setBanner("info", "Signed in with a valid token, but no user profile exists for this subject.");
    return;
  }

  const profile = state.sessionView.user;
  $("whoami-chip").textContent = profile.email;
  $("whoami-chip").hidden = false;
  $("sign-out-btn").hidden = false;
  $("profile-name").textContent = profile.full_name;
  $("profile-email").textContent = profile.email;
  $("profile-id").textContent = profile.id;

  renderOrgList();
  renderInvitations();

  const activeIds = new Set(state.sessionView.activeOrgs.map((org) => org.id));
  if (!state.selectedOrgId || !activeIds.has(state.selectedOrgId)) {
    state.selectedOrgId = state.sessionView.activeOrgs[0]?.id ?? null;
  }

  if (state.selectedOrgId) {
    renderOrgHeader();
    await loadOrgDetails(state.selectedOrgId);
  } else {
    renderOrgHeader();
  }

  if (message) setBanner(kind, message);
}

function renderOrgList() {
  const list = $("org-list");
  list.replaceChildren();

  if (state.sessionView.activeOrgs.length === 0) {
    list.append(el("li", { className: "muted small-text", text: "No active organizations yet." }));
    return;
  }

  for (const org of state.sessionView.activeOrgs) {
    const btn = el("button", {
      type: "button",
      className: "org-btn",
      "aria-current": String(org.id === state.selectedOrgId),
    }, [
      el("span", { text: org.name }),
      el("span", { className: "badge", text: org.role }),
    ]);
    btn.addEventListener("click", async () => {
      const changed = state.selectedOrgId !== org.id;
      state.selectedOrgId = org.id;
      if (changed) {
        renderOrgList();
        renderOrgHeader();
      }
      await loadOrgDetails(org.id);
    });
    list.append(el("li", {}, [btn]));
  }
}

function renderInvitations() {
  const { pendingInvitations, revokedMemberships } = state.sessionView;

  $("invitations-card").hidden = pendingInvitations.length === 0;
  const list = $("invitation-list");
  list.replaceChildren();
  for (const inv of pendingInvitations) {
    const acceptBtn = el("button", {
      type: "button",
      className: "small",
      text: "Accept invitation",
    });
    acceptBtn.addEventListener("click", () =>
      runAction(async () => {
        await apiFetch(`/api/invitations/${encodeURIComponent(inv.membershipId)}/accept`, {
          method: "POST",
        });
        await enterWorkspace("Invitation accepted. You now have access to the organization.");
      }),
    );

    list.append(
      el("li", { className: "invitation-item" }, [
        el("div", {}, [
          el("span", { text: "Role offered: " }),
          el("span", { className: "badge", text: inv.role }),
        ]),
        el("div", { className: "uuid-line", text: `Org: ${inv.organizationId}` }),
        el("div", { className: "row" }, [acceptBtn]),
      ]),
    );
  }

  $("revoked-card").hidden = revokedMemberships.length === 0;
  const revokedList = $("revoked-list");
  revokedList.replaceChildren();
  for (const row of revokedMemberships) {
    revokedList.append(
      el("li", {
        text: `Org ${shortId(row.organizationId)} (was ${row.role}) - revoked; ask an owner to re-invite`,
      }),
    );
  }
}

function renderOrgHeader() {
  const org = state.sessionView?.activeOrgs.find((o) => o.id === state.selectedOrgId);
  $("no-org-card").hidden = Boolean(org);
  $("org-detail").hidden = !org;
  if (!org) return;

  $("org-title").textContent = org.name;
  $("org-my-role").textContent = org.role;
  $("org-id-label").textContent = org.id;
  $("invite-form").hidden = org.role !== "owner";
}

async function loadOrgDetails(orgId) {
  const seq = ++state.orgRequestSeq;
  try {
    const [membersRes, auditRes] = await Promise.all([
      apiFetch(`/api/organizations/${encodeURIComponent(orgId)}/members`),
      apiFetch(`/api/organizations/${encodeURIComponent(orgId)}/audit`),
    ]);
    if (seq !== state.orgRequestSeq || state.selectedOrgId !== orgId) return;

    const org = state.sessionView.activeOrgs.find((o) => o.id === orgId);
    const myRole = org?.role ?? null;
    state.members = membersRes.members;

    renderRoster(myRole);
    renderAudit(membersRes.members, auditRes.events);
  } catch (err) {
    if (await handleAuthFailure(err)) return;
    if (seq !== state.orgRequestSeq) return;
    setBanner("error", err.message);
  }
}

function renderRoster(myRole) {
  const body = $("roster-body");
  body.replaceChildren();

  for (const member of state.members) {
    const view = memberRowView(member, myRole);
    const actions = el("td");
    const actionWrap = el("div", { className: "row-actions" });

    if (view.canChangeRole) {
      const select = el("select", { "aria-label": `New role for ${view.email}` });
      for (const role of view.nextRoles) {
        select.append(el("option", { value: role, text: role }));
      }
      const changeBtn = el("button", {
        type: "button",
        className: "secondary small",
        text: "Change role",
      });
      changeBtn.addEventListener("click", () =>
        runAction(async () => {
          await apiFetch(
            `/api/organizations/${encodeURIComponent(state.selectedOrgId)}/members/${encodeURIComponent(view.userId)}`,
            { method: "PATCH", body: { role: select.value } },
          );
          await enterWorkspace(`Updated ${view.email}'s role to ${select.value}.`);
        }),
      );
      actionWrap.append(select, changeBtn);
    }

    if (view.canRevoke) {
      const revokeBtn = el("button", {
        type: "button",
        className: "danger small",
        text: view.revokeLabel,
      });
      revokeBtn.addEventListener("click", () => {
        if (!window.confirm(`${view.revokeLabel} for ${view.email}?`)) return;
        runAction(async () => {
          await apiFetch(
            `/api/organizations/${encodeURIComponent(state.selectedOrgId)}/members/${encodeURIComponent(view.userId)}`,
            { method: "DELETE" },
          );
          await enterWorkspace(`${view.revokeLabel}: ${view.email}.`);
        });
      });
      actionWrap.append(revokeBtn);
    }

    if (view.canTransferOwnership) {
      const transferBtn = el("button", {
        type: "button",
        className: "secondary small",
        text: "Transfer ownership",
      });
      transferBtn.addEventListener("click", () => {
        if (
          !window.confirm(
            `Transfer ownership of this organization to ${view.email}? You will become an admin.`,
          )
        ) {
          return;
        }
        runAction(async () => {
          await apiFetch(
            `/api/organizations/${encodeURIComponent(state.selectedOrgId)}/members/${encodeURIComponent(view.userId)}/transfer-ownership`,
            { method: "POST" },
          );
          await enterWorkspace(
            `Ownership transferred to ${view.email}. Your role is now admin.`,
          );
        });
      });
      actionWrap.append(transferBtn);
    }

    if (!view.canChangeRole && !view.canRevoke && !view.canTransferOwnership) {
      actionWrap.append(
        el("span", {
          className: "muted small-text",
          text: view.role === "owner" ? "Current owner" : "-",
        }),
      );
    }

    actions.append(actionWrap);

    body.append(
      el("tr", {}, [
        el("td", {}, [
          document.createTextNode(view.fullName),
          el("span", { className: "member-sub", text: view.email }),
        ]),
        el("td", { text: view.role }),
        el("td", {}, [
          el("span", { className: `badge status-${view.status}`, text: view.status }),
        ]),
        actions,
      ]),
    );
  }
}

function renderAudit(members, events) {
  const list = $("audit-list");
  list.replaceChildren();

  if (events.length === 0) {
    list.append(el("li", { className: "muted small-text", text: "No audit events visible." }));
    return;
  }

  for (const raw of [...events].reverse()) {
    const item = auditEventView(raw, members);
    let timeLabel = item.createdAt;
    try {
      timeLabel = new Date(item.createdAt).toLocaleString();
    } catch {
      // keep raw timestamp
    }
    list.append(
      el("li", { className: "audit-item" }, [
        el("span", { text: item.summary }),
        el("time", { datetime: item.createdAt, text: timeLabel }),
      ]),
    );
  }
}

let actionInFlight = false;
async function runAction(fn) {
  if (actionInFlight) return;
  actionInFlight = true;
  try {
    await fn();
  } catch (err) {
    if (!(await handleAuthFailure(err))) {
      // Refresh from server truth in case roles/membership changed underneath us,
      // then surface the original failure banner.
      const detail = err.message;
      if (state.token) await enterWorkspace(null, "info");
      setBanner("error", detail);
    }
  } finally {
    actionInFlight = false;
  }
}

$("token-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const token = $("token-input").value.trim();
  if (!token) {
    setBanner("error", "Paste a bearer token first.");
    return;
  }
  saveToken(token);
  $("token-input").value = "";
  await enterWorkspace("Signed in.");
});

$("dev-token-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const userId = $("dev-user-input").value.trim();
  if (!isValidUuid(userId)) {
    setBanner("error", "Enter a valid user UUID (e.g. 11111111-1111-1111-1111-111111111111).");
    return;
  }
  try {
    setBanner("info", "Requesting development token...");
    const res = await fetch(`/api/dev/token?sub=${encodeURIComponent(userId)}`, {
      cache: "no-store",
    });
    const data = await res.json();
    if (!res.ok) {
      throw new Error(describeError(res.status, data?.error));
    }
    sessionStorage.setItem(LAST_DEV_USER_KEY, userId);
    saveToken(data.token);
    await enterWorkspace("Signed in with a development token.");
  } catch (err) {
    setBanner("error", err.message || "Could not mint a development token.");
  }
});

$("sign-out-btn").addEventListener("click", () => {
  signOut("Signed out. Token removed from sessionStorage.");
});

$("refresh-me-btn").addEventListener("click", () =>
  runAction(() => enterWorkspace("Refreshed from server.")),
);
$("refresh-org-btn").addEventListener("click", () =>
  runAction(async () => {
    await enterWorkspace("Refreshed from server.");
  }),
);

$("create-org-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const input = $("org-name-input");
  const name = input.value.trim();
  if (!name) return;
  runAction(async () => {
    const created = await apiFetch("/api/organizations", {
      method: "POST",
      body: { name },
    });
    input.value = "";
    state.selectedOrgId = created.organization_id;
    await enterWorkspace(`Created organization "${name}".`);
  });
});

$("invite-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const emailInput = $("invite-email");
  const email = emailInput.value.trim();
  const role = $("invite-role").value;
  if (!email) return;
  runAction(async () => {
    await apiFetch(`/api/organizations/${encodeURIComponent(state.selectedOrgId)}/invitations`, {
      method: "POST",
      body: { email, role },
    });
    emailInput.value = "";
    await enterWorkspace(`Invited ${email} as ${role}.`);
  });
});

async function boot() {
  const savedDevUser = sessionStorage.getItem(LAST_DEV_USER_KEY);
  if (savedDevUser) $("dev-user-input").value = savedDevUser;

  try {
    const res = await fetch("/api/public-config", { cache: "no-store" });
    const cfg = res.ok ? await res.json() : { devAuthEnabled: false };
    $("dev-auth-panel").hidden = cfg.devAuthEnabled !== true;
  } catch {
    $("dev-auth-panel").hidden = true;
  }

  if (state.token) {
    await enterWorkspace("Session restored from this tab.");
  }
}

boot();

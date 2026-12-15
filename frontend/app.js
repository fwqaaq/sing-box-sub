(() => {
  "use strict";

  const metaEl = document.querySelector('meta[name="admin-base"]');
  const ADMIN_BASE = (metaEl && metaEl.getAttribute("content")) || "/admin";

  const PROTO_LABELS = {
    "vless-reality": "VLESS-REALITY",
    "hy2": "Hysteria2",
    "anytls": "AnyTLS",
    "vless-ws": "VLESS-WS(CDN)",
  };

  let csrfToken = "";
  let stateData = null;
  let pollTimer = null;

  function fmtBytes(n) {
    n = Number(n || 0);
    if (n < 1024) return `${n} B`;
    const units = ["KB", "MB", "GB", "TB"];
    let u = -1;
    do {
      n /= 1024;
      u += 1;
    } while (n >= 1024 && u < units.length - 1);
    return `${n.toFixed(n >= 100 ? 0 : n >= 10 ? 1 : 2)} ${units[u]}`;
  }

  function fmtDuration(sec) {
    sec = Math.max(0, Number(sec || 0));
    if (sec < 60) return `${sec}秒`;
    const d = Math.floor(sec / 86400);
    const h = Math.floor((sec % 86400) / 3600);
    const m = Math.floor((sec % 3600) / 60);
    if (d > 0) return `${d}天${h}小时`;
    if (h > 0) return `${h}小时${m}分`;
    return `${m}分钟`;
  }

  function fmtAgo(ts, now) {
    if (!ts) return "未使用";
    const diff = Math.max(0, now - ts);
    if (diff < 15) return "刚刚";
    if (diff < 60) return `${diff}秒前`;
    if (diff < 3600) return `${Math.floor(diff / 60)}分钟前`;
    if (diff < 86400) return `${Math.floor(diff / 3600)}小时前`;
    return `${Math.floor(diff / 86400)}天前`;
  }

  function fmtDate(ts) {
    if (!ts) return "-";
    const d = new Date(ts * 1000);
    const pad = (v) => String(v).padStart(2, "0");
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
  }

  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({
      "&": "&amp;",
      "<": "&lt;",
      ">": "&gt;",
      '"': "&quot;",
      "'": "&#39;",
    }[c]));
  }

  function showToast(msg) {
    const el = document.getElementById("toast");
    el.textContent = msg;
    el.classList.remove("hidden");
    clearTimeout(el._t);
    el._t = setTimeout(() => el.classList.add("hidden"), 2500);
  }

  async function apiFetch(path, opts = {}) {
    const headers = Object.assign({}, opts.headers || {});
    if (opts.body && !(opts.body instanceof FormData)) {
      headers["Content-Type"] = "application/json";
    }
    if (opts.method && opts.method !== "GET" && opts.method !== "HEAD" && csrfToken) {
      headers["X-CSRF-Token"] = csrfToken;
    }
    const res = await fetch(`${ADMIN_BASE}/api${path}`, Object.assign({}, opts, { headers, credentials: "same-origin" }));
    if (res.status === 401 && path !== "/login") {
      showLogin();
      throw new Error("登录已过期，请重新登录");
    }
    const data = await res.json();
    if (!res.ok || !data.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    return data;
  }

  function showLogin() {
    clearInterval(pollTimer);
    pollTimer = null;
    document.getElementById("appView").classList.add("hidden");
    document.getElementById("loginView").classList.remove("hidden");
  }

  function showApp() {
    document.getElementById("loginView").classList.add("hidden");
    document.getElementById("appView").classList.remove("hidden");
    loadOverview();
    loadVpngate(true);
    if (!pollTimer) {
      pollTimer = setInterval(() => { loadOverview(true); loadVpngate(); }, 4000);
    }
  }

  async function copyText(txt) {
    try {
      await navigator.clipboard.writeText(txt);
      showToast("已复制到剪贴板");
    } catch {
      const ta = document.createElement("textarea");
      ta.value = txt;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
      showToast("已复制到剪贴板");
    }
  }

  function closeModal() {
    document.getElementById("modalBackdrop").classList.add("hidden");
    document.getElementById("modalBox").innerHTML = "";
  }

  function openModal(html) {
    document.getElementById("modalBox").innerHTML = html;
    document.getElementById("modalBackdrop").classList.remove("hidden");
  }

  function findUser(uid) {
    return ((stateData && stateData.users) || []).find((x) => Number(x.id) === Number(uid));
  }

  function protoCheckboxes(selected) {
    const set = new Set(selected || Object.keys(PROTO_LABELS));
    return Object.entries(PROTO_LABELS)
      .map(([k, label]) =>
        `<label class="check-item"><input type="checkbox" name="proto" value="${k}" ${set.has(k) ? "checked" : ""} />${esc(label)}</label>`
      )
      .join("");
  }

  function renderUserCard(u, now) {
    const isOwner = u.role === "owner";
    const st = u.status;
    let statusBadge = "";
    if (u.online && st === "active") {
      statusBadge = `<span class="badge badge-online"><span class="dot"></span>在线 · ${u.active_connections} 连接</span>`;
    } else if (st === "active") {
      statusBadge = `<span class="badge badge-active">已启用 · 离线</span>`;
    } else if (st === "disabled") {
      statusBadge = `<span class="badge badge-disabled">已停用</span>`;
    } else if (st === "expired") {
      statusBadge = `<span class="badge badge-warn">已到期停用</span>`;
    } else {
      statusBadge = `<span class="badge badge-warn">已超流量停用</span>`;
    }

    const roleBadge = isOwner ? `<span class="badge badge-owner">主账号</span>` : "";
    const speedBadge = u.online ? `<span class="badge num">↑${fmtBytes(u.upload_bps)}/s ↓${fmtBytes(u.download_bps)}/s</span>` : "";
    const createdDays = Math.max(0, Math.floor((now - u.created_at) / 86400));
    const sinceFirstTxt = u.first_used_at ? `${fmtDuration(now - u.first_used_at)} (${fmtDate(u.first_used_at).slice(0, 10)})` : "尚未首次连接";

    let expiryTxt = "永久有效";
    if (u.start_on_first_use && !u.first_used_at && u.ttl_days) {
      expiryTxt = `未激活 (首连后 ${u.ttl_days} 天有效)`;
    } else if (u.expires_at) {
      const rem = u.expires_at - now;
      expiryTxt = rem > 0 ? `剩余 ${fmtDuration(rem)} (${fmtDate(u.expires_at).slice(0, 10)})` : `已过期 (${fmtDate(u.expires_at).slice(0, 10)})`;
    }

    const limit = Number(u.traffic_limit_bytes || 0);
    const pct = limit > 0 ? Math.min(100, Math.round((u.total_bytes * 100) / limit)) : 0;
    const barCls = pct >= 95 ? "danger" : pct >= 80 ? "warn" : "";
    const quotaBar = limit > 0 ? `<div class="progress-track"><div class="progress-fill ${barCls}" style="width:${pct}%"></div></div>` : "";

    const cls = isOwner ? "is-owner" : (st !== "active" ? "is-off" : (u.online ? "is-online" : ""));
    const protos = (u.allowed_protocols || []).map((p) => `<span class="pill">${esc(PROTO_LABELS[p] || p)}</span>`).join("");

    const actionBtns = [
      `<button class="btn-sm btn-primary" type="button" data-action="share" data-uid="${u.id}">链接与二维码</button>`,
      `<button class="btn-sm" type="button" data-action="edit" data-uid="${u.id}">配置与配额</button>`,
    ];
    if (!isOwner) {
      if (st === "active") {
        actionBtns.push(`<button class="btn-sm btn-danger" type="button" data-action="disable" data-uid="${u.id}">停用并断连</button>`);
      } else {
        actionBtns.push(`<button class="btn-sm btn-success" type="button" data-action="enable" data-uid="${u.id}">启用/续期</button>`);
      }
    }
    if (u.online) {
      actionBtns.push(`<button class="btn-sm btn-warn" type="button" data-action="kick" data-uid="${u.id}">踢下线</button>`);
    }
    actionBtns.push(`<button class="btn-sm" type="button" data-action="more" data-uid="${u.id}">更多</button>`);

    return `
      <div class="card user-card ${cls}">
        <div class="user-head">
          <div>
            <div class="user-name">${esc(u.display_name)} ${roleBadge} ${statusBadge} ${speedBadge}</div>
            ${u.note ? `<div style="font-size:12px;color:var(--muted);margin-top:3px;">备注：${esc(u.note)}</div>` : ""}
            <div class="proto-pills">${protos}</div>
          </div>
          <div style="text-align:right;font-size:12px;color:var(--muted);" class="num">
            <div>${expiryTxt}</div>
            <div>最近上线：${fmtAgo(u.last_seen_at, now)}</div>
          </div>
        </div>

        <div class="metrics-grid num">
          <div class="m-item">
            <small>累计流量 ${limit > 0 ? `/ 上限 ${fmtBytes(limit)}` : ""}</small>
            <strong>${fmtBytes(u.total_bytes)}</strong>
            <small>↑${fmtBytes(u.upload_bytes)} · ↓${fmtBytes(u.download_bytes)}</small>
          </div>
          <div class="m-item">
            <small>今日流量 / 近7天</small>
            <strong>${fmtBytes(u.today_total_bytes)}</strong>
            <small>7天 ${fmtBytes(u.recent_7d_total_bytes)}</small>
          </div>
          <div class="m-item">
            <small>实际活跃时长</small>
            <strong>${fmtDuration(u.active_seconds)}</strong>
            <small>今日 ${fmtDuration(u.today_active_seconds)} · ${u.connection_count} 次连接</small>
          </div>
          <div class="m-item">
            <small>开通跨度</small>
            <strong>已开 ${createdDays} 天</strong>
            <small>首用：${sinceFirstTxt}</small>
          </div>
        </div>
        ${quotaBar}
        <div class="card-actions">${actionBtns.join("")}</div>
      </div>
    `;
  }

  function renderOverview(data) {
    stateData = data;
    const now = data.now;
    document.getElementById("profileTitle").textContent = `${data.profile_name} · 多用户管控`;
    const g = data.global || {};
    document.getElementById("statusSubtitle").textContent = g.clash_api_ok
      ? `内核在线 · ${g.active_connections || 0} 活跃连接 · ↑${fmtBytes(g.upload_bps || 0)}/s ↓${fmtBytes(g.download_bps || 0)}/s`
      : "clash_api 连接中...";

    const ow = data.owner_summary || {};
    const fr = data.friends_summary || {};
    document.getElementById("ownerTotalVal").textContent = fmtBytes(ow.total_bytes || 0);
    document.getElementById("ownerSubVal").textContent = `今日 ${fmtBytes(ow.today_total_bytes || 0)} · 活跃 ${fmtDuration(ow.active_seconds || 0)} · ${ow.active_connections || 0} 连接`;
    document.getElementById("friendCountVal").textContent = fr.count || 0;
    document.getElementById("friendsTotalVal").textContent = fmtBytes(fr.total_bytes || 0);
    document.getElementById("friendsSubVal").textContent = `今日 ${fmtBytes(fr.today_total_bytes || 0)} · 活跃 ${fmtDuration(fr.active_seconds || 0)} · ${fr.online_count || 0} 人在线`;

    const sumBoth = (ow.total_bytes || 0) + (fr.total_bytes || 0);
    const owPct = sumBoth > 0 ? Math.round(((ow.total_bytes || 0) * 100) / sumBoth) : 50;
    const frPct = sumBoth > 0 ? 100 - owPct : 50;
    document.getElementById("splitLabelOwner").textContent = `本人 ${owPct}% (${fmtBytes(ow.total_bytes || 0)})`;
    document.getElementById("splitLabelFriend").textContent = `朋友 ${frPct}% (${fmtBytes(fr.total_bytes || 0)})`;
    document.getElementById("splitOwnerBar").style.width = `${owPct}%`;
    document.getElementById("splitFriendBar").style.width = `${frPct}%`;

    const cf = data.cf_cache || {};
    const counts = cf.counts || {};
    document.getElementById("cfCacheInfo").textContent = cf.updated_at
      ? `CF 优选缓存: CT=${counts.CT || 0} CU=${counts.CU || 0} CM=${counts.CM || 0} · 更新于 ${cf.updated_at.slice(0, 19).replace("T", " ")} UTC`
      : "CF 优选缓存: 暂无缓存，使用动态域名回源";

    document.getElementById("usersList").innerHTML = data.users.map((u) => renderUserCard(u, now)).join("");
    document.getElementById("auditList").innerHTML =
      (data.audit_logs || [])
        .map((a) => `<div class="audit-item num">[${fmtDate(a.created_at)}] <b>${esc(a.actor)}</b> · ${esc(a.action)} · ${esc(a.target_label)} — ${esc(a.detail)}</div>`)
        .join("") || '<div class="audit-item">暂无操作记录</div>';
  }

  async function loadOverview(silent = false) {
    try {
      const data = await apiFetch("/overview");
      renderOverview(data);
    } catch (err) {
      if (!silent) showToast(err.message);
    }
  }

  let vpngateLoadedAt = 0;
  async function loadVpngate(force = false) {
    if (!force && Date.now() - vpngateLoadedAt < 60000) return;
    vpngateLoadedAt = Date.now();
    try {
      const data = await apiFetch("/vpngate/status");
      const vg = data.vpngate || {};
      const card = document.getElementById("vpngateCard");
      if (!vg.enabled) {
        card.classList.add("hidden");
        return;
      }
      card.classList.remove("hidden");
      const labels = { JP: "日本钉死", KR: "韩国钉死" };
      const rows = ["JP", "KR"].map((cc) => {
        const rawPins = (vg.pinned || {})[cc] || [];
        const pins = Array.isArray(rawPins) ? rawPins : [rawPins];
        const pool = (vg.countries || {})[cc] || {};
        const poolText = pool.pool != null
          ? `池 ${pool.pool} 个 · 存活 ${pool.alive}/${pool.candidates}`
          : "池状态未知";
        const pinRows = (pins.length ? pins : [{}]).map((pin, i) => {
          const isp = pin.isp || {};
          const ispText = isp.isp
            ? `${esc(isp.isp)}${isp.proxy || isp.hosting ? "（机房/代理判定）" : "（住宅判定）"}`
            : "ISP 未知";
          const since = pin.since ? `自 ${fmtDate(pin.since)}` : "";
          const label = labels[cc] + (i === 0 ? "" : String(i + 1));
          return `<div style="font-weight:600;">${label} <span class="num">${esc(pin.ip || "-")}</span></div>
          <div class="stat-sub num">${ispText} · ${esc(pin.hostname || "")} ${since}</div>`;
        }).join("");
        return `<div style="padding:8px 0;border-top:1px solid var(--border, #e5e7eb);">
          ${pinRows}
          <div class="stat-sub num">${poolText}</div>
        </div>`;
      }).join("");
      const switches = (vg.switches || []).slice(-5).reverse().map((s) =>
        `<div class="audit-item num">[${esc(s.at)} UTC] ${esc(s.country)} 换钉 ${esc(s.old_ip)} → ${esc(s.new_ip)}（${esc(s.reason)}）</div>`
      ).join("");
      document.getElementById("vpngateBody").innerHTML =
        rows +
        `<div class="stat-sub num" style="margin-top:6px;">最近收割：${esc(vg.last_harvest_at || "-")} UTC（每 30 分钟一轮）</div>` +
        (switches ? `<details style="margin-top:6px;"><summary style="cursor:pointer;font-size:13px;">换钉记录</summary>${switches}</details>` : "");
    } catch (err) {
      /* status card is best-effort; keep panel usable */
    }
  }

  function openShareModal(uid) {
    const u = findUser(uid);
    if (!u) return;
    const qrSrc = `${ADMIN_BASE}/api/users/${u.id}/qr.svg?t=${Date.now()}`;
    openModal(`
      <div class="modal-head"><h3>${esc(u.display_name)} 的专属订阅</h3><button class="btn-sm" type="button" data-close-modal="1">关闭</button></div>
      <div style="text-align:center;">
        <div class="qr-wrap"><img src="${qrSrc}" alt="订阅二维码" /></div>
        <div style="font-size:12px;color:var(--muted);">使用 Shadowrocket / sing-box / Clash Verge 扫码或直接复制链接</div>
      </div>
      <div class="url-box">${esc(u.urls.default)}</div>
      <div class="actions-row" style="margin-bottom:10px;">
        <button class="btn-primary" style="flex:1;" type="button" data-copy-variant="default" data-uid="${u.id}">一键复制默认链接 (电信优选)</button>
      </div>
      <div style="font-size:12px;color:var(--muted);margin-bottom:6px;">快捷线路参数变体：</div>
      <div class="actions-row">
        <button class="btn-sm" type="button" data-copy-variant="cu" data-uid="${u.id}">联通优选 (?isp=cu)</button>
        <button class="btn-sm" type="button" data-copy-variant="cm" data-uid="${u.id}">移动优选 (?isp=cm)</button>
        <button class="btn-sm" type="button" data-copy-variant="all_isp" data-uid="${u.id}">三网混合 (?isp=all)</button>
        <button class="btn-sm" type="button" data-copy-variant="no_anytls" data-uid="${u.id}">隐藏 AnyTLS</button>
        <button class="btn-sm" type="button" data-copy-variant="clash" data-uid="${u.id}">强制 Clash YAML</button>
        <button class="btn-sm" type="button" data-copy-variant="singbox" data-uid="${u.id}">强制 sing-box JSON</button>
      </div>
    `);
  }

  function openEditModal(uid) {
    const u = findUser(uid);
    if (!u) return;
    const limitGb = u.traffic_limit_bytes > 0 ? Math.round((u.traffic_limit_bytes / (1024 ** 3)) * 100) / 100 : 0;
    const remDays = u.expires_at ? Math.max(1, Math.ceil((u.expires_at - stateData.now) / 86400)) : (u.ttl_days || 0);
    openModal(`
      <div class="modal-head"><h3>编辑 · ${esc(u.display_name)}</h3><button class="btn-sm" type="button" data-close-modal="1">取消</button></div>
      <form id="editForm">
        <label class="field">显示名称</label>
        <input name="display_name" type="text" required value="${esc(u.display_name)}" />
        <div class="grid-2">
          <div>
            <label class="field">有效期天数（0 为永久）</label>
            <input name="ttl_days" type="number" min="0" value="${remDays}" ${u.role === "owner" ? "disabled" : ""} />
          </div>
          <div>
            <label class="field">流量上限 GB（0 为不限）</label>
            <input name="traffic_limit_gb" type="number" min="0" step="1" value="${limitGb}" ${u.role === "owner" ? "disabled" : ""} />
          </div>
        </div>
        <label class="field">允许协议</label>
        <div class="check-row">${protoCheckboxes(u.allowed_protocols)}</div>
        <label class="field">备注</label>
        <input name="note" type="text" value="${esc(u.note)}" />
        <button class="btn-primary" type="submit" style="width:100%;margin-top:14px;">保存并热生效</button>
      </form>
    `);
    document.getElementById("editForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const f = e.target;
      const protos = Array.from(f.querySelectorAll('input[name="proto"]:checked')).map((x) => x.value);
      if (!protos.length) return showToast("请至少勾选一个协议");
      const payload = { display_name: f.display_name.value, allowed_protocols: protos, note: f.note.value };
      if (u.role !== "owner") {
        const days = Number(f.ttl_days.value || 0);
        payload.traffic_limit_gb = Number(f.traffic_limit_gb.value || 0);
        if (days === 0) {
          payload.never_expire = true;
        } else {
          payload.ttl_days = days;
          payload.start_on_first_use = false;
        }
      }
      try {
        await apiFetch(`/users/${uid}`, { method: "PATCH", body: JSON.stringify(payload) });
        closeModal();
        showToast("配置已更新并同步");
        loadOverview(true);
      } catch (err) {
        showToast(err.message);
      }
    });
  }

  async function disableUser(uid) {
    const u = findUser(uid);
    const name = u ? u.display_name : `#${uid}`;
    if (!confirm(`确定停用「${name}」？\n停用后将立即踢断其当前活跃连接，并使订阅链接和节点凭据失效。`)) return;
    try {
      const res = await apiFetch(`/users/${uid}/disable`, { method: "POST", body: "{}" });
      showToast(`已停用并踢断 ${res.kicked} 条活跃连接`);
      loadOverview(true);
    } catch (err) {
      showToast(err.message);
    }
  }

  function openEnableModal(uid) {
    const u = findUser(uid);
    if (!u) return;
    const expired = u.expires_at && u.expires_at <= stateData.now;
    openModal(`
      <div class="modal-head"><h3>启用 / 续期 · ${esc(u.display_name)}</h3><button class="btn-sm" type="button" data-close-modal="1">取消</button></div>
      <form id="enableForm">
        <p style="font-size:13px;color:var(--muted);">${expired ? "该账号已过期，请填写续期天数后再启用：" : "可选填重新设置的延长天数（留空保持当前期限）："}</p>
        <label class="field">续期天数</label>
        <input name="extend_days" type="number" min="0" value="${expired ? 30 : 0}" />
        <button class="btn-success" type="submit" style="width:100%;margin-top:14px;">确认启用</button>
      </form>
    `);
    document.getElementById("enableForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await apiFetch(`/users/${uid}/enable`, {
          method: "POST",
          body: JSON.stringify({ extend_days: Number(e.target.extend_days.value || 0) }),
        });
        closeModal();
        showToast("账号已重新启用");
        loadOverview(true);
      } catch (err) {
        showToast(err.message);
      }
    });
  }

  async function kickUser(uid) {
    try {
      const res = await apiFetch(`/users/${uid}/kick`, { method: "POST", body: "{}" });
      showToast(`已踢断 ${res.kicked} 条活跃连接`);
      loadOverview(true);
    } catch (err) {
      showToast(err.message);
    }
  }

  function openMoreModal(uid) {
    const u = findUser(uid);
    if (!u) return;
    openModal(`
      <div class="modal-head"><h3>更多操作 · ${esc(u.display_name)}</h3><button class="btn-sm" type="button" data-close-modal="1">关闭</button></div>
      <div style="display:flex;flex-direction:column;gap:8px;">
        <button type="button" data-more-action="reset-usage" data-uid="${u.id}">清零流量与活跃时长（重置周期）</button>
        <button type="button" data-more-action="rotate-token" data-uid="${u.id}">仅更换订阅链接（旧链接失效）</button>
        <button class="btn-warn" type="button" data-more-action="rotate-all" data-uid="${u.id}">彻底轮换订阅与节点凭据（旧设备需重导）</button>
        ${u.role !== "owner" ? `<button class="btn-danger" type="button" data-more-action="delete" data-uid="${u.id}">彻底删除该朋友账号</button>` : ""}
      </div>
    `);
  }

  async function doUserAction(uid, action, body, okMsg) {
    try {
      await apiFetch(`/users/${uid}/${action}`, { method: "POST", body: JSON.stringify(body) });
      closeModal();
      showToast(okMsg);
      loadOverview(true);
    } catch (err) {
      showToast(err.message);
    }
  }

  // Event delegation for user cards and modals
  document.getElementById("usersList").addEventListener("click", (e) => {
    const btn = e.target.closest("button[data-action]");
    if (!btn) return;
    const uid = Number(btn.dataset.uid);
    const act = btn.dataset.action;
    if (act === "share") openShareModal(uid);
    else if (act === "edit") openEditModal(uid);
    else if (act === "disable") disableUser(uid);
    else if (act === "enable") openEnableModal(uid);
    else if (act === "kick") kickUser(uid);
    else if (act === "more") openMoreModal(uid);
  });

  document.getElementById("modalBackdrop").addEventListener("click", async (e) => {
    if (e.target.id === "modalBackdrop" || e.target.closest("[data-close-modal]")) {
      closeModal();
      return;
    }
    const copyBtn = e.target.closest("button[data-copy-variant]");
    if (copyBtn) {
      const u = findUser(Number(copyBtn.dataset.uid));
      const key = copyBtn.dataset.copyVariant;
      if (u && u.urls && u.urls[key]) copyText(u.urls[key]);
      return;
    }
    const moreBtn = e.target.closest("button[data-more-action]");
    if (moreBtn) {
      const uid = Number(moreBtn.dataset.uid);
      const u = findUser(uid);
      const name = u ? u.display_name : `#${uid}`;
      const act = moreBtn.dataset.moreAction;
      if (act === "reset-usage") {
        await doUserAction(uid, "reset-usage", {}, "已清零流量与活跃时长统计");
      } else if (act === "rotate-token") {
        await doUserAction(uid, "rotate", { token_only: true }, "已更换订阅链接，原有节点凭据不变");
      } else if (act === "rotate-all") {
        if (!confirm(`确定重置「${name}」的全部节点密码和订阅链接？\n重置后对方必须重新导入新订阅链接才能连上。`)) return;
        await doUserAction(uid, "rotate", { token_only: false }, "已轮换所有凭据并断开旧连接");
      } else if (act === "delete") {
        if (!confirm(`确定彻底删除「${name}」及历史统计？不可恢复。`)) return;
        try {
          await apiFetch(`/users/${uid}`, { method: "DELETE" });
          closeModal();
          showToast("已删除账号");
          loadOverview(true);
        } catch (err) {
          showToast(err.message);
        }
      }
    }
  });

  document.getElementById("btnAddFriend").addEventListener("click", () => {
    openModal(`
      <div class="modal-head"><h3>新建朋友订阅</h3><button class="btn-sm" type="button" data-close-modal="1">取消</button></div>
      <form id="createForm">
        <label class="field">朋友昵称 / 备注名</label>
        <input name="display_name" type="text" required placeholder="例如：小明" />
        <div class="grid-2">
          <div>
            <label class="field">有效期天数（0 为永久）</label>
            <input name="ttl_days" type="number" min="0" value="30" />
          </div>
          <div>
            <label class="field">流量上限 GB（0 为不限）</label>
            <input name="traffic_limit_gb" type="number" min="0" step="1" value="100" />
          </div>
        </div>
        <label class="check-item" style="margin-top:10px;width:100%;">
          <input type="checkbox" name="start_on_first_use" checked /> 从朋友首次实际连上节点才开始倒计时
        </label>
        <label class="field">允许使用的协议</label>
        <div class="check-row">${protoCheckboxes()}</div>
        <label class="field">备注（可选）</label>
        <input name="note" type="text" placeholder="例如：手机端使用" />
        <button class="btn-primary" type="submit" style="width:100%;margin-top:14px;">生成专属订阅链接</button>
      </form>
    `);
    document.getElementById("createForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const f = e.target;
      const protos = Array.from(f.querySelectorAll('input[name="proto"]:checked')).map((x) => x.value);
      if (!protos.length) return showToast("请至少勾选一个协议");
      try {
        const res = await apiFetch("/users", {
          method: "POST",
          body: JSON.stringify({
            display_name: f.display_name.value,
            ttl_days: Number(f.ttl_days.value || 0),
            traffic_limit_gb: Number(f.traffic_limit_gb.value || 0),
            start_on_first_use: f.start_on_first_use.checked,
            allowed_protocols: protos,
            note: f.note.value,
          }),
        });
        showToast("已创建订阅并同步生效");
        await loadOverview(true);
        openShareModal(res.user.id);
      } catch (err) {
        showToast(err.message);
      }
    });
  });

  document.getElementById("btnRefresh").addEventListener("click", () => { loadOverview(); loadVpngate(true); });
  document.getElementById("btnVpngateRefresh").addEventListener("click", () => loadVpngate(true));

  document.getElementById("btnConns").addEventListener("click", async () => {
    try {
      const res = await apiFetch("/connections");
      const list = res.connections || [];
      const rows = list.length
        ? list.map((c) => `<div class="audit-item num"><b>${esc(c.display_name)}</b> [${esc(c.inbound)}] → ${esc(c.host)}:${esc(c.port)} (↑${fmtBytes(c.upload)} ↓${fmtBytes(c.download)})</div>`).join("")
        : '<div class="audit-item">当前无活跃连接</div>';
      openModal(`<div class="modal-head"><h3>实时活跃连接 (${list.length})</h3><button class="btn-sm" type="button" data-close-modal="1">关闭</button></div>${rows}`);
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById("btnPasswd").addEventListener("click", () => {
    openModal(`
      <div class="modal-head"><h3>修改后台登录密码</h3><button class="btn-sm" type="button" data-close-modal="1">取消</button></div>
      <form id="pwForm">
        <label class="field">当前密码</label>
        <input name="cur" type="password" required />
        <label class="field">新密码（至少 8 位）</label>
        <input name="nxt" type="password" minlength="8" required />
        <button class="btn-primary" type="submit" style="width:100%;margin-top:14px;">更新密码</button>
      </form>
    `);
    document.getElementById("pwForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const res = await apiFetch("/password", {
          method: "POST",
          body: JSON.stringify({ current_password: e.target.cur.value, new_password: e.target.nxt.value }),
        });
        csrfToken = res.csrf_token;
        closeModal();
        showToast("密码已更新");
      } catch (err) {
        showToast(err.message);
      }
    });
  });

  document.getElementById("btnLogout").addEventListener("click", async () => {
    try {
      await apiFetch("/logout", { method: "POST", body: "{}" });
    } catch {}
    csrfToken = "";
    showLogin();
  });

  document.getElementById("loginForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const errEl = document.getElementById("loginError");
    errEl.classList.add("hidden");
    try {
      const res = await apiFetch("/login", {
        method: "POST",
        body: JSON.stringify({ password: document.getElementById("loginPassword").value }),
      });
      document.getElementById("loginPassword").value = "";
      csrfToken = res.csrf_token;
      showApp();
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove("hidden");
    }
  });

  (async function boot() {
    try {
      const me = await apiFetch("/me");
      csrfToken = me.csrf_token;
      showApp();
    } catch {
      showLogin();
    }
  })();
})();

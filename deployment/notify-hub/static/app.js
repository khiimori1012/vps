(function () {
  "use strict";

  const state = {
    user: null,
    csrfToken: "",
    baseUrl: "https://notify.example.com",
    egressIp: "198.51.100.20",
    setupTokenRequired: false,
    authMode: "login",
    activeTab: "bindings",
    bindings: [],
    groups: [],
    messages: [],
    admin: null,
    revealedKey: "",
    keyVisible: false,
    codeTab: 1,
    uploadedFiles: [],
    testSendInFlight: false,
    testSendIdempotencyKey: null,
    lastTestReceipt: null,
    testSelection: null,
    sessionGen: 0,
    modalGen: 0,
    activeSend: null,
    pollTimer: null,
    countdownTimer: null,
    emailCooldownTimer: null,
    historyTickTimer: null,
  };

  const PLATFORM_NAMES = {
    dingtalk_group: "钉钉群",
    feishu_group: "飞书群",
    wecom_group: "企业微信内部群",
  };

  const SOURCE_NAMES = {
    api_v1: "公开 API",
    serverchan: "Server酱 兼容接口",
    web_test: "网页发图测试",
    group_test: "单群连通测试",
  };

  const SHORT_ICON = { wecom: "微", dingtalk: "钉", feishu: "飞", email: "邮" };
  const CHANNEL_NAMES = { wecom: "微信", dingtalk: "钉钉", feishu: "飞书", email: "邮件" };

  function $(id) {
    return document.getElementById(id);
  }

  function esc(str) {
    return String(str == null ? "" : str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function toast(msg) {
    const el = $("toastBox");
    el.textContent = msg;
    el.classList.add("show");
    clearTimeout(el._tid);
    el._tid = setTimeout(function () {
      el.classList.remove("show");
    }, 2800);
  }

  function copyText(text, okMsg) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(
        function () {
          toast(okMsg || "已复制到剪贴板");
        },
        function () {
          fallbackCopy(text, okMsg);
        }
      );
    } else {
      fallbackCopy(text, okMsg);
    }
  }

  function fallbackCopy(text, okMsg) {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.className = "sr-only-copy";
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand("copy");
      toast(okMsg || "已复制到剪贴板");
    } catch (_e) {
      toast("复制失败，请手动选中复制");
    }
    document.body.removeChild(ta);
  }

  function formatRemain(seconds) {
    const s = Math.max(0, Math.floor(Number(seconds) || 0));
    if (s <= 0) return "已过期";
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    const sec = s % 60;
    const pad2 = function (n) {
      return String(n).padStart(2, "0");
    };
    if (h > 0) return h + " 小时 " + pad2(m) + " 分 " + pad2(sec) + " 秒后销毁";
    if (m > 0) return m + " 分 " + pad2(sec) + " 秒后销毁";
    return sec + " 秒后销毁";
  }

  function updateLiveMediaCountdowns() {
    const nowSec = Math.floor(Date.now() / 1000);
    document.querySelectorAll("[data-expires-at]").forEach(function (el) {
      const exp = Number(el.getAttribute("data-expires-at") || 0);
      if (!exp) return;
      const left = Math.max(0, exp - nowSec);
      el.textContent = formatRemain(left);
    });
  }

  function ensureHistoryTicker() {
    if (state.historyTickTimer) return;
    state.historyTickTimer = setInterval(function () {
      if (state.activeTab === "history") {
        updateLiveMediaCountdowns();
      }
    }, 1000);
  }

  function formatIsoLocal(iso) {
    if (!iso) return "";
    const d = new Date(iso);
    if (isNaN(d.getTime())) return iso;
    const pad = function (n) {
      return String(n).padStart(2, "0");
    };
    return (
      d.getFullYear() +
      "-" +
      pad(d.getMonth() + 1) +
      "-" +
      pad(d.getDate()) +
      " " +
      pad(d.getHours()) +
      ":" +
      pad(d.getMinutes())
    );
  }

  const staleRequest = new Error("请求已失效");

  async function api(url, opts) {
    const gen = state.sessionGen;
    try {
      const data = await request(url, opts);
      if (gen !== state.sessionGen) throw staleRequest;
      return data;
    } catch (err) {
      if (gen !== state.sessionGen) throw staleRequest;
      if (err.status === 401 && state.user) {
        endSession();
        throw staleRequest;
      }
      throw err;
    }
  }

  async function modalApi(url, opts) {
    const gen = state.modalGen;
    try {
      const result = await api(url, opts);
      if (gen !== state.modalGen) throw staleRequest;
      return result;
    } catch (err) {
      if (gen !== state.modalGen) throw staleRequest;
      throw err;
    }
  }

  async function request(url, opts) {
    const options = opts || {};
    const method = (options.method || "GET").toUpperCase();
    const headers = Object.assign({}, options.headers || {});
    if (method !== "GET" && method !== "HEAD" && state.csrfToken) {
      headers["X-CSRF-Token"] = state.csrfToken;
    }
    let body = options.body;
    if (body && !(body instanceof FormData) && typeof body === "object") {
      headers["Content-Type"] = "application/json";
      body = JSON.stringify(body);
    }
    const resp = await fetch(url, {
      method: method,
      headers: headers,
      body: body,
      credentials: "same-origin",
    });
    let data = {};
    try {
      data = await resp.json();
    } catch (_e) {
      if (resp.ok) throw new Error("服务未返回有效回执，请保留本次请求复查。");
      data = { ok: false, error: "服务响应解析失败（HTTP " + resp.status + "）" };
    }
    if (!resp.ok) {
      const err = new Error(data.error || data.message || "请求失败（HTTP " + resp.status + "）");
      err.status = resp.status;
      err.data = data;
      err.retryAfter = Number(resp.headers.get("Retry-After") || data.retry_after || 0);
      throw err;
    }
    return data;
  }

  // ------------------------------------------------------------------
  // View Switching & Bootstrap
  // ------------------------------------------------------------------

  function showView(name) {
    ["loading", "setup", "auth", "main"].forEach(function (v) {
      $("view-" + v).classList.toggle("hidden", v !== name);
    });
  }

  function switchAuthMode(mode) {
    state.authMode = mode;
    $("authTabLogin").classList.toggle("btn-primary", mode === "login");
    $("authTabReg").classList.toggle("btn-primary", mode === "register");
    $("inviteField").classList.toggle("hidden", mode !== "register");
    $("btnAuthSubmit").textContent = mode === "register" ? "使用邀请码注册并进入" : "登录通知站";
    $("authErr").classList.add("hidden");
  }

  function setMainTab(tabName) {
    if (tabName === "admin" && (!state.user || state.user.role !== "admin")) {
      tabName = "bindings";
    }
    state.activeTab = tabName;
    document.querySelectorAll("#mainNav .tab-btn").forEach(function (btn) {
      btn.classList.toggle("active", btn.getAttribute("data-tab") === tabName);
    });
    ["bindings", "api", "history", "admin"].forEach(function (t) {
      $("tab-" + t).classList.toggle("hidden", t !== tabName);
    });
    if (tabName === "history") loadHistory();
    if (tabName === "admin") loadAdminOverview();
    if (tabName === "api") {
      renderTestTargets();
      renderThumbs();
      renderCodeSnippet();
    }
  }

  async function bootstrap() {
    try {
      const st = await api("/api/auth/status");
      state.baseUrl = st.base_url || state.baseUrl;
      state.egressIp = st.egress_ip || state.egressIp;

      if (st.needs_setup) {
        state.setupTokenRequired = Boolean(st.setup_token_required);
        const tokField = $("setupTokenField");
        if (tokField) {
          tokField.classList.toggle("hidden", !state.setupTokenRequired);
        }
        showView("setup");
        return;
      }
      if (!st.authenticated) {
        const params = new URLSearchParams(window.location.search);
        const inv = (params.get("invite") || "").trim();
        if (inv) {
          $("authInvite").value = inv;
          switchAuthMode("register");
        } else {
          switchAuthMode("login");
        }
        showView("auth");
        return;
      }

      state.user = st.user;
      state.csrfToken = st.csrf_token || "";
      await enterMainConsole();
    } catch (err) {
      if (err === staleRequest) return;
      showView("auth");
      $("authErr").textContent = err.message || "无法连接后端服务";
      $("authErr").classList.remove("hidden");
    }
  }

  async function enterMainConsole() {
    showView("main");
    const roleLabel = state.user.role === "admin" ? "站长" : "成员";
    $("currentUserLabel").textContent = "当前账号：" + state.user.username + "（" + roleLabel + "）";
    $("navAdminBtn").classList.toggle("hidden", state.user.role !== "admin");
    $("sendKeyDisplay").textContent = state.user.send_key_prefix || "nk_••••••••";
    state.keyVisible = false;
    state.revealedKey = "";

    await Promise.all([loadMe(), loadBindingsAndGroups()]);
    setMainTab(state.activeTab || "bindings");
  }

  async function loadMe() {
    const res = await api("/api/ui/me");
    state.user = res.user;
    state.baseUrl = res.base_url || state.baseUrl;
    if (!state.keyVisible) {
      $("sendKeyDisplay").textContent = res.user.send_key_prefix;
    }
    const u = res.usage || {};
    $("usageSummary").textContent =
      "近 1 小时 " +
      (u.hourly || 0) +
      "/" +
      (u.hourly_limit || 60) +
      " · 今日 " +
      (u.daily || 0) +
      "/" +
      (u.daily_limit || 200);
  }

  async function loadBindingsAndGroups() {
    const data = await api("/api/ui/bootstrap");
    state.bindings = data.bindings || [];
    state.groups = data.groups || [];
    renderPersonalChannels();
    renderGroupList();
    renderTestTargets();
    renderHistoryChannelOptions();
    renderCodeSnippet();
  }

  // ------------------------------------------------------------------
  // Tab 1: Personal Channels + Promoted Multi-Group Section
  // ------------------------------------------------------------------

  function renderPersonalChannels() {
    const grid = $("channelGrid");
    grid.innerHTML = state.bindings
      .map(function (c) {
        let badge = '<span class="badge badge-idle"><span class="dot dot-idle"></span>未绑定</span>';
        if (!c.provider_ready && !c.bound) {
          badge = '<span class="badge badge-warn"><span class="dot dot-warn"></span>站长尚未配置底座</span>';
        } else if (c.bound && c.status === "error") {
          badge = '<span class="badge badge-err"><span class="dot dot-err"></span>投递异常</span>';
        } else if (c.bound && c.status === "disabled") {
          badge = '<span class="badge badge-warn"><span class="dot dot-warn"></span>已暂停</span>';
        } else if (c.bound && c.is_default) {
          badge = '<span class="badge badge-ok"><span class="dot dot-ok"></span>已开启接收</span>';
        } else if (c.bound) {
          badge = '<span class="badge badge-warn"><span class="dot dot-warn"></span>已绑定（非默认）</span>';
        }

        const bindLabel =
          c.channel === "email"
            ? c.bound
              ? "更换邮箱"
              : "点链接一键绑定"
            : c.bound
            ? "重新扫码绑定"
            : "扫码一键绑定";

        const disableBind = !c.provider_ready || c.bind_ready === false ? " disabled" : "";

        return (
          '<div class="card ch-card">' +
          '<div class="ch-top">' +
          '<div class="ch-name"><span class="ch-icon">' +
          esc(SHORT_ICON[c.channel] || "通") +
          "</span>" +
          esc(c.name) +
          "</div>" +
          badge +
          "</div>" +
          '<div class="ch-meta">' +
          esc(c.bind_ready === false && c.bind_reason ? c.bind_reason : c.desc) +
          "</div>" +
          (!c.provider_ready
            ? '<div class="hint">站长尚未在管理后台启用此平台底座，配置完成后即可扫码或点链接绑定。</div>'
            : "") +
          (c.bound
            ? '<div class="ch-target"><strong>当前接收目标：</strong>' + esc(c.target_label) + "</div>"
            : "") +
          (c.last_error
            ? '<div class="alert alert-err alert-compact">' + esc(c.last_error) + "</div>"
            : "") +
          '<div class="ch-actions">' +
          '<button type="button" class="btn ' +
          (c.bound ? "" : "btn-primary") +
          ' btn-sm" data-bind-ch="' +
          esc(c.channel) +
          '"' +
          disableBind +
          ">" +
          esc(bindLabel) +
          "</button>" +
          (c.bound
            ? '<label class="switch-lbl"><input type="checkbox" data-toggle-ch="' +
              esc(c.channel) +
              '"' +
              (c.is_default && c.status !== "disabled" ? " checked" : "") +
              ' /> 默认接收</label>' +
              '<button type="button" class="btn btn-sm btn-danger push-right" data-unbind-ch="' +
              esc(c.channel) +
              '">解绑</button>'
            : "") +
          "</div>" +
          "</div>"
        );
      })
      .join("");
  }

  function renderGroupList() {
    const box = $("groupList");
    if (!state.groups.length) {
      box.innerHTML =
        '<div class="empty-box"><strong>还没有添加推送群组</strong>' +
        '<p class="hint">点击右上角「新增群组」，绑定你的钉钉群、飞书群或企业微信内部群机器人。</p></div>';
      return;
    }
    box.innerHTML = state.groups
      .map(function (g) {
        let stBadge = '<span class="badge badge-ok"><span class="dot dot-ok"></span>启用中</span>';
        if (g.status === "disabled") {
          stBadge = '<span class="badge badge-warn"><span class="dot dot-warn"></span>已暂停</span>';
        } else if (g.status === "error") {
          stBadge = '<span class="badge badge-err"><span class="dot dot-err"></span>投递异常</span>';
        }
        return (
          '<div class="group-item">' +
          '<div class="hist-top">' +
          '<div class="hist-row">' +
          '<span class="badge badge-brand">' +
          esc(PLATFORM_NAMES[g.platform] || g.platform) +
          "</span>" +
          "<strong>" +
          esc(g.name) +
          "</strong>" +
          "<code>group:" +
          esc(g.slug) +
          "</code>" +
          (g.has_secret ? '<span class="badge badge-idle">已开启加签</span>' : "") +
          "</div>" +
          stBadge +
          "</div>" +
          '<div class="hint">群机器人地址：<code>' +
          esc(g.url_masked) +
          "</code></div>" +
          (g.last_error
            ? '<div class="alert alert-err alert-compact">' + esc(g.last_error) + "</div>"
            : "") +
          '<div class="ch-actions">' +
          '<label class="switch-lbl"><input type="checkbox" data-group-default="' +
          g.id +
          '"' +
          (g.is_default ? " checked" : "") +
          " /> 默认随常规推送发出</label>" +
          '<button type="button" class="btn btn-sm" data-group-toggle="' +
          g.id +
          '" data-next-status="' +
          (g.status === "disabled" ? "active" : "disabled") +
          '">' +
          (g.status === "disabled" ? "恢复启用" : "暂停") +
          "</button>" +
          '<button type="button" class="btn btn-sm" data-group-test="' +
          g.id +
          '">单群测发</button>' +
          '<button type="button" class="btn btn-sm" data-group-edit="' +
          g.id +
          '">编辑</button>' +
          '<button type="button" class="btn btn-sm btn-danger push-right" data-group-del="' +
          g.id +
          '">删除</button>' +
          "</div>" +
          "</div>"
        );
      })
      .join("");
  }

  // ------------------------------------------------------------------
  // Modals (Bind Personal Channels, Group CRUD, Key Reset Confirm)
  // ------------------------------------------------------------------

  function clearModalTimers() {
    clearInterval(state.pollTimer);
    clearInterval(state.countdownTimer);
    clearInterval(state.emailCooldownTimer);
    state.pollTimer = null;
    state.countdownTimer = null;
    state.emailCooldownTimer = null;
  }

  function openModal(title, htmlBody) {
    state.modalGen++;
    clearModalTimers();
    $("modalTitle").textContent = title;
    $("modalBody").innerHTML = htmlBody;
    $("appModal").classList.add("open");
  }

  function cleanupUiResources() {
    state.sessionGen++;
    closeModal();
    clearInterval(state.historyTickTimer);
    state.historyTickTimer = null;
    const hint = $("toastBox");
    clearTimeout(hint._tid);
    hint.classList.remove("show");
    state.uploadedFiles.forEach(function (item) {
      if (item.previewUrl) URL.revokeObjectURL(item.previewUrl);
      item.previewUrl = null;
    });
    $("thumbList").replaceChildren();
  }

  function endSession() {
    cleanupUiResources();
    Object.assign(state, {user: null, csrfToken: "", revealedKey: "", keyVisible: false,
      bindings: [], groups: [], messages: [], admin: null, activeTab: "bindings",
      uploadedFiles: [], activeSend: null, testSendInFlight: false, testSelection: null,
      testSendIdempotencyKey: null, lastTestReceipt: null});
    $("testSendForm").reset();
    $("authForm").reset();
    ["testResultBox", "testChannelChecks", "channelGrid", "historyList", "adminProviderGrid",
      "adminUsersList", "sendKeyDisplay", "codeSnippet", "groupList", "inviteList"].forEach(function (id) {
      if ($(id)) $(id).replaceChildren();
    });
    $("testResultBox").classList.add("hidden");
    switchAuthMode("login");
    showView("auth");
  }

  function closeModal() {
    state.modalGen++;
    clearModalTimers();
    $("appModal").classList.remove("open");
    $("modalBody").innerHTML = "";
  }

  async function openBindModal(channel) {
    if (channel === "email") {
      openModal(
        "邮件一键同意绑定",
        '<p class="sec-desc">输入你的接收邮箱，点击邮件里的同意确认链接即可开启原图内嵌通知（链接 15 分钟有效）。</p>' +
          '<div id="emailModalErr" class="alert alert-err hidden top-gap"></div>' +
          '<div id="emailModalOk" class="alert alert-info hidden top-gap"></div>' +
          '<form id="emailBindForm" class="top-gap" novalidate>' +
          '<div class="field"><label for="emailBindInput">接收邮箱地址</label>' +
          '<input class="input" type="email" id="emailBindInput" placeholder="例如：user@example.com" required /></div>' +
          '<button type="submit" class="btn btn-primary btn-full" id="btnSendEmailLink">发送同意链接</button>' +
          "</form>"
      );
      $("emailBindForm").addEventListener("submit", handleEmailChallengeSubmit);
      return;
    }

    const meta = state.bindings.find(function (x) {
      return x.channel === channel;
    });
    const chName = meta ? meta.name : channel;
    openModal(chName + " · 扫码一键同意绑定", '<div class="center-box"><div class="hint">正在生成 6 位确认码...</div></div>');

    try {
      const res = await modalApi("/api/ui/bindings/" + channel + "/challenge", { method: "POST" });
      const ch = res.challenge;
      const qrHtml = res.has_qr
        ? '<div class="qr-box"><img src="/api/ui/provider-qr/' + esc(channel) + "?t=" + Date.now() + '" alt="' + esc(chName) + '邀请二维码" /></div>'
        : '<div class="qr-box"><strong>尚未上传邀请二维码</strong><span class="hint">请联系站长在管理后台上传 ' + esc(chName) + " 邀请二维码</span></div>";

      const oauthBtn =
        channel === "feishu" && res.oauth_url
          ? '<a class="btn btn-primary btn-sm" href="' + esc(res.oauth_url) + '">飞书网页一键授权同意</a>'
          : "";

      $("modalBody").innerHTML =
        '<p class="sec-desc">1. 用' +
        esc(chName) +
        "扫描下方站长邀请二维码进入通知窗口；<br>2. 在对话窗中发送下方 6 位确认码，系统自动认出并完成绑定。</p>" +
        qrHtml +
        '<div class="code-big" id="bindCodeVal">' +
        esc(ch.display_code) +
        "</div>" +
        '<div class="modal-actions">' +
        '<button type="button" class="btn btn-sm" id="btnCopyBindCode">复制确认码</button>' +
        oauthBtn +
        '<button type="button" class="btn btn-sm hidden" id="btnRegenBindCode">重新生成确认码</button>' +
        "</div>" +
        '<div class="hint compact-center" id="bindCountdown">等待确认中...</div>';

      $("btnCopyBindCode").addEventListener("click", function () {
        copyText(ch.display_code, "已复制确认码：" + ch.display_code);
        this.textContent = "已复制";
      });
      $("btnRegenBindCode").addEventListener("click", function () {
        openBindModal(channel);
      });

      let secs = Number(ch.expires_in || 600);
      function tick() {
        const el = $("bindCountdown");
        if (!el) return;
        if (secs <= 0) {
          clearInterval(state.countdownTimer);
          clearInterval(state.pollTimer);
          el.innerHTML = '<span class="text-err">确认码已过期，请点击上方按钮重新生成。</span>';
          $("btnRegenBindCode").classList.remove("hidden");
          return;
        }
        const m = Math.floor(secs / 60);
        const s = String(secs % 60).padStart(2, "0");
        el.textContent = "等待你在" + chName + "发送确认码（剩余 " + m + " 分 " + s + " 秒）...";
        secs -= 1;
      }
      tick();
      state.countdownTimer = setInterval(tick, 1000);

      state.pollTimer = setInterval(async function () {
        try {
          const p = await modalApi("/api/ui/bindings/" + channel + "/challenge/" + ch.challenge_id);
          if (p.challenge && p.challenge.status === "confirmed") {
            closeModal();
            await loadBindingsAndGroups();
            toast(chName + "绑定成功，可直接发图文测试");
          } else if (p.challenge && p.challenge.status === "expired") {
            secs = 0;
            tick();
          }
        } catch (_e) {
          // ignore transient poll errors
        }
      }, 3000);
    } catch (err) {
      if (err === staleRequest) return;
      $("modalBody").innerHTML = '<div class="alert alert-err">' + esc(err.message) + "</div>";
    }
  }

  async function handleEmailChallengeSubmit(ev) {
    ev.preventDefault();
    const emailVal = ($("emailBindInput").value || "").trim();
    const errEl = $("emailModalErr");
    const okEl = $("emailModalOk");
    const btn = $("btnSendEmailLink");
    errEl.classList.add("hidden");
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(emailVal)) {
      errEl.textContent = "请输入正确的电子邮箱格式。";
      errEl.classList.remove("hidden");
      return;
    }
    btn.disabled = true;
    btn.textContent = "发送中...";
    try {
      const res = await modalApi("/api/ui/bindings/email/challenge", {
        method: "POST",
        body: { email: emailVal },
      });
      okEl.textContent =
        "同意确认邮件已发送到 " +
        res.challenge.email_masked +
        "，请前往邮箱点击确认链接（15 分钟内有效）。";
      okEl.classList.remove("hidden");
      startEmailCooldown(res.challenge.cooldown_seconds || 60);
      // Poll challenge confirmation
      const cid = res.challenge.challenge_id;
      clearInterval(state.pollTimer);
      state.pollTimer = setInterval(async function () {
        try {
          const p = await modalApi("/api/ui/bindings/email/challenge/" + cid);
          if (p.challenge && p.challenge.status === "confirmed") {
            closeModal();
            await loadBindingsAndGroups();
            toast("邮箱已同意并绑定成功");
          }
        } catch (_e) {
          // ignore
        }
      }, 3000);
    } catch (err) {
      if (err === staleRequest) return;
      errEl.textContent = err.message;
      errEl.classList.remove("hidden");
      if (err.status === 429 && err.retryAfter > 0) {
        startEmailCooldown(err.retryAfter);
      } else {
        btn.disabled = false;
        btn.textContent = "发送同意链接";
      }
    }
  }

  function startEmailCooldown(seconds) {
    let left = Math.max(1, Number(seconds) || 60);
    const btn = $("btnSendEmailLink");
    clearInterval(state.emailCooldownTimer);
    function upd() {
      if (!btn) return;
      if (left <= 0) {
        clearInterval(state.emailCooldownTimer);
        btn.disabled = false;
        btn.textContent = "重新发送同意链接";
        return;
      }
      btn.disabled = true;
      btn.textContent = "已发送（" + left + " 秒后可重发）";
      left -= 1;
    }
    upd();
    state.emailCooldownTimer = setInterval(upd, 1000);
  }

  function openGroupModal(editingGroup) {
    const isEdit = Boolean(editingGroup);
    openModal(
      isEdit ? "编辑推送群组" : "新增推送群组",
      '<div id="groupModalErr" class="alert alert-err hidden"></div>' +
        '<form id="groupForm" novalidate>' +
        '<div class="field"><label for="grpPlatform">群机器人平台</label>' +
        '<select class="input" id="grpPlatform">' +
        '<option value="dingtalk_group">钉钉群机器人（oapi.dingtalk.com）</option>' +
        '<option value="feishu_group">飞书群机器人（open.feishu.cn / larksuite）</option>' +
        '<option value="wecom_group">企业微信内部群机器人（qyapi.weixin.qq.com）</option>' +
        "</select></div>" +
        '<div class="field"><label for="grpName">群显示名称</label>' +
        '<input class="input" id="grpName" placeholder="例如：运维告警群" value="' +
        esc(isEdit ? editingGroup.name : "") +
        '" required /></div>' +
        '<div class="field"><label for="grpSlug">群英文标识（slug，用于 API 指定）</label>' +
        '<input class="input" id="grpSlug" placeholder="例如：ops-alert（2~32 位小写字母、数字或短横线）" value="' +
        esc(isEdit ? editingGroup.slug : "") +
        '" required /></div>' +
        '<div class="field"><label for="grpUrl">群机器人 Webhook 地址（仅限官方 HTTPS 域名）</label>' +
        '<input class="input" id="grpUrl" placeholder="' +
        (isEdit ? "已加密保存（留空则保留原地址）" : "粘贴完整 HTTPS 群机器人 Webhook 地址") +
        '" /></div>' +
        '<div class="field"><label for="grpSecret">加签密钥 Secret（可选，仅钉钉群 / 飞书群支持）</label>' +
        '<input class="input" id="grpSecret" placeholder="' +
        (isEdit && editingGroup.has_secret ? "已加密保存（留空则保留原密钥）" : "如未开启加签可留空") +
        '" /></div>' +
        '<div class="field"><label class="switch-lbl"><input type="checkbox" id="grpDefault"' +
        (isEdit && editingGroup.is_default ? " checked" : "") +
        " /> 设为默认接收群（调用 API 未指定目标时一并发送）</label></div>" +
        '<button type="submit" class="btn btn-primary btn-full">' +
        (isEdit ? "保存修改" : "加密保存群组") +
        "</button>" +
        "</form>"
    );

    if (isEdit) {
      $("grpPlatform").value = editingGroup.platform;
    }

    const modalSlugSuffix = Math.random().toString(36).slice(2, 6).replace(/[^a-z0-9]/g, "0");

    function buildAutoGroupSlug(rawName, platform) {
      const ascii = String(rawName || "")
        .toLowerCase()
        .replace(/[^a-z0-9-]+/g, "-")
        .replace(/^-+|-+$/g, "")
        .slice(0, 32);
      if (ascii.length >= 2) return ascii;
      if (!String(rawName || "").trim()) return "";
      const prefixMap = {
        dingtalk_group: "dingtalk-group",
        feishu_group: "feishu-group",
        wecom_group: "wecom-group",
      };
      const base = prefixMap[platform] || "group";
      return (base + "-" + modalSlugSuffix).slice(0, 32);
    }

    function syncAutoSlug() {
      if (!isEdit && !$("grpSlug").dataset.touched) {
        $("grpSlug").value = buildAutoGroupSlug($("grpName").value, $("grpPlatform").value);
      }
    }

    $("grpName").addEventListener("input", syncAutoSlug);
    $("grpPlatform").addEventListener("change", syncAutoSlug);
    $("grpSlug").addEventListener("input", function () {
      this.dataset.touched = "1";
    });

    $("groupForm").addEventListener("submit", async function (ev) {
      ev.preventDefault();
      const errEl = $("groupModalErr");
      errEl.classList.add("hidden");
      const payload = {
        platform: $("grpPlatform").value,
        name: $("grpName").value.trim(),
        slug: $("grpSlug").value.trim().toLowerCase(),
        is_default: $("grpDefault").checked,
      };
      const urlVal = $("grpUrl").value.trim();
      const secVal = $("grpSecret").value.trim();
      if (!isEdit || urlVal) payload.webhook_url = urlVal;
      if (!isEdit || secVal) payload.secret = secVal;

      try {
        if (isEdit) {
          await api("/api/ui/groups/" + editingGroup.id, { method: "PATCH", body: payload });
          toast("群组配置已更新");
        } else {
          await api("/api/ui/groups", { method: "POST", body: payload });
          toast("群组已加密保存");
        }
        closeModal();
        await loadBindingsAndGroups();
      } catch (err) {
        if (err === staleRequest) return;
        errEl.textContent = err.message;
        errEl.classList.remove("hidden");
      }
    });
  }

  function openResetKeyModal() {
    openModal(
      "确认重置专属推送密钥",
      '<div class="alert alert-warn">重置后旧推送密钥将立刻失效，所有调用本通知站的脚本和定时任务都需要同步更换新密钥。</div>' +
        '<div class="modal-actions">' +
        '<button type="button" class="btn" id="btnCancelResetKey">取消</button>' +
        '<button type="button" class="btn btn-danger" id="btnConfirmResetKey">确定立即重置</button>' +
        "</div>"
    );
    $("btnCancelResetKey").addEventListener("click", closeModal);
    $("btnConfirmResetKey").addEventListener("click", async function () {
      try {
        const res = await api("/api/ui/send-key/reset", { method: "POST" });
        state.revealedKey = res.send_key;
        state.keyVisible = true;
        state.user.send_key_prefix = res.send_key_prefix;
        $("sendKeyDisplay").textContent = res.send_key;
        renderCodeSnippet();
        closeModal();
        toast("已生成新推送密钥，旧密钥已立即作废");
      } catch (err) {
        if (err === staleRequest) return;
        toast(err.message);
      }
    });
  }

  // ------------------------------------------------------------------
  // Tab 2: Public API Snippets & Image Upload Test
  // ------------------------------------------------------------------

  function getSelectedTestTargets() {
    const personal = [];
    const groups = [];
    document.querySelectorAll("#testChannelChecks input:checked").forEach(function (el) {
      const val = el.value;
      if (val.indexOf("group:") === 0) groups.push(val.slice(6));
      else personal.push(val);
    });
    return { personal: personal, groups: groups };
  }

  function renderCodeSnippet() {
    const key = state.keyVisible && state.revealedKey ? state.revealedKey : "<你的推送密钥>";
    const base = state.baseUrl || "https://notify.example.com";
    const picked = getSelectedTestTargets();
    const samplePersonal = picked.personal;
    const sampleGroups = picked.groups;

    let code = "";
    if (state.codeTab === 1) {
      code =
        "curl -X POST " +
        base +
        "/api/v1/send \\\n" +
        '  -H "Authorization: Bearer ' +
        key +
        '" \\\n' +
        '  -F "title=服务巡检完成" \\\n' +
        '  -F "content=各项状态正常，附图为监控快照" \\\n' +
        (samplePersonal.length ? '  -F "channels=' + samplePersonal.join(",") + '" \\\n' : "") +
        (sampleGroups.length ? '  -F "groups=' + sampleGroups.join(",") + '" \\\n' : "") +
        '  -F "images=@./snapshot.png"';
    } else if (state.codeTab === 2) {
      code =
        "curl -X POST " +
        base +
        "/" +
        key +
        ".send \\\n" +
        '  -d "title=定时任务完成提醒" \\\n' +
        '  -d "desp=本次任务已执行完毕，共处理 42 条记录"' +
        (samplePersonal.length ? ' \\\n  -d "channel=' + samplePersonal.join(",") + '"' : "") +
        (sampleGroups.length ? ' \\\n  -d "groups=' + sampleGroups.join(",") + '"' : "");
    } else {
      const chLine = samplePersonal.length
        ? '            "channels": "' + samplePersonal.join(",") + '",\n'
        : "";
      const grpLine = sampleGroups.length
        ? '            "groups": "' + sampleGroups.join(",") + '",\n'
        : "";
      code =
        "import requests\n\n" +
        "with open(\"snapshot.png\", \"rb\") as fh:\n" +
        "    resp = requests.post(\n" +
        '        "' +
        base +
        '/api/v1/send",\n' +
        '        headers={"Authorization": "Bearer ' +
        key +
        '"},\n' +
        "        data={\n" +
        '            "title": "定时巡检报告",\n' +
        '            "content": "全站运行正常",\n' +
        chLine +
        grpLine +
        "        },\n" +
        '        files=[("images", ("snapshot.png", fh, "image/png"))],\n' +
        "        timeout=30,\n" +
        "    )\n" +
        "print(resp.json())";
    }
    $("codeSnippet").textContent = code;
    document.querySelectorAll("[data-code-tab]").forEach(function (btn) {
      btn.classList.toggle("btn-primary", Number(btn.getAttribute("data-code-tab")) === state.codeTab);
    });
  }

  function renderTestTargets() {
    const boundPersonal = state.bindings.filter(function (c) {
      return c.bound && c.status !== "disabled";
    });
    const activeGroups = state.groups.filter(function (g) {
      return g.status !== "disabled";
    });
    const total = boundPersonal.length + activeGroups.length;
    $("apiNoChannelWarn").classList.toggle("hidden", total > 0);
    $("btnSendTest").disabled = state.testSendInFlight || total === 0;
    $("btnSendTest").textContent = state.testSendInFlight ? "发送中..." : "立即发送测试图文";

    if (!total) {
      $("testChannelChecks").innerHTML = '<span class="hint">暂无可用接收目标</span>';
      return;
    }

    const parts = [];
    boundPersonal.forEach(function (c) {
      parts.push(
        '<label class="switch-lbl"><input type="checkbox" value="' +
          esc(c.channel) +
          '"' +
          (c.is_default ? " checked" : "") +
          " /> " +
          esc(c.name) +
          "</label>"
      );
    });
    activeGroups.forEach(function (g) {
      parts.push(
        '<label class="switch-lbl"><input type="checkbox" value="group:' +
          esc(g.slug) +
          '"' +
          (g.is_default ? " checked" : "") +
          " /> " +
          esc(PLATFORM_NAMES[g.platform] || "群") +
          " · " +
          esc(g.name) +
          "</label>"
      );
    });
    $("testChannelChecks").innerHTML = parts.join("");
    if (state.testSelection) {
      $("testChannelChecks").querySelectorAll("input").forEach(function (el) {
        el.checked = state.testSelection.includes(el.value);
      });
    }
  }

  function handleSelectedFiles(fileList) {
    const errEl = $("imgErr");
    errEl.classList.add("hidden");
    const allowed = ["image/png", "image/jpeg", "image/webp", "image/gif"];
    Array.from(fileList || []).forEach(function (f) {
      if (state.uploadedFiles.length >= 3) {
        errEl.textContent = "单次推送最多附带 3 张图片。";
        errEl.classList.remove("hidden");
        return;
      }
      if (allowed.indexOf(f.type) === -1) {
        errEl.textContent = "不支持的文件格式：" + f.name + "（仅允许 PNG、JPEG、WEBP、GIF）。";
        errEl.classList.remove("hidden");
        return;
      }
      if (f.size > 5 * 1024 * 1024) {
        errEl.textContent = "图片超过 5 MB 上限：" + f.name + "，请压缩后再上传。";
        errEl.classList.remove("hidden");
        return;
      }
      state.testSendIdempotencyKey = null;
      state.uploadedFiles.push({ file: f, previewUrl: URL.createObjectURL(f), description: "" });
    });
    $("imgInput").value = "";
    renderThumbs();
  }

  function renderThumbs() {
    $("thumbList").innerHTML = state.uploadedFiles
      .map(function (item, idx) {
        if (!item.previewUrl) item.previewUrl = URL.createObjectURL(item.file);
        return (
          '<div class="thumb">' +
          '<button type="button" class="thumb-del" data-remove-img="' +
          idx +
          '" aria-label="移除图片">x</button>' +
          '<img src="' +
          esc(item.previewUrl) +
          '" alt="' +
          esc(item.file.name) +
          '" />' +
          '<div class="thumb-name">' +
          esc(item.file.name) +
          "</div>" +
          '<input type="text" class="thumb-caption" data-img-desc="' +
          idx +
          '" maxlength="120" placeholder="图片说明（可选）" value="' +
          esc(item.description || "") +
          '" />' +
          "</div>"
        );
      })
      .join("");
  }

  async function handleTestSendSubmit(ev) {
    ev.preventDefault();
    if (state.testSendInFlight) return;
    const title = $("testTitle").value.trim();
    const body = $("testBody").value.trim();
    const picked = getSelectedTestTargets();
    const btn = $("btnSendTest");
    const box = $("testResultBox");

    if (!picked.personal.length && !picked.groups.length) {
      box.className = "alert alert-warn top-gap";
      box.textContent = "请至少勾选一个接收渠道或群组后再发送。";
      toast("请至少勾选一个接收渠道或群组");
      return;
    }

    if (!title && !body && !state.uploadedFiles.length) {
      toast("请填写标题、正文或选择至少一张图片");
      return;
    }

    state.testSendInFlight = true;
    const send = {};
    state.activeSend = send;
    if (!state.testSendIdempotencyKey) {
      const bytes = crypto.getRandomValues(new Uint8Array(16));
      state.testSendIdempotencyKey = Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("");
    }
    const key = state.testSendIdempotencyKey;
    state.testSelection = picked.personal.concat(picked.groups.map(slug => "group:" + slug));
    btn.disabled = true;
    btn.textContent = "发送中...";
    box.classList.add("hidden");

    try {
      const fd = new FormData();
      fd.append("idempotency_key", key);
      fd.append("title", title);
      fd.append("content", body);
      if (picked.personal.length) fd.append("channels", picked.personal.join(","));
      if (picked.groups.length) fd.append("groups", picked.groups.join(","));
      state.uploadedFiles.forEach(function (item) {
        fd.append("images", item.file, item.file.name);
        fd.append("image_descriptions", (item.description || "").trim());
      });

      const res = await api("/api/ui/test-send", {
        method: "POST", headers: { "Idempotency-Key": key }, body: fd,
      });
      state.lastTestReceipt = res;
      const delivs = res.deliveries || [];
      const cls =
        res.status === "sent"
          ? "alert-ok"
          : ["partial", "unconfirmed", "in_progress"].includes(res.status)
          ? "alert-warn"
          : "alert-err";
      const head =
        res.status === "sent"
          ? "全部通道推送成功"
          : res.status === "partial"
          ? "部分通道推送成功"
          : res.status === "unconfirmed"
          ? "接收情况待核实，请勿重复发送"
          : res.status === "in_progress"
          ? "仍在处理中，请稍后再次点击发送复查"
          : "推送失败";

      box.className = "alert " + cls + " top-gap";
      box.innerHTML =
        "<strong>" +
        esc(head) +
        (res.status === "in_progress"
          ? "</strong>。系统会沿用原防重编号，请勿改动内容或换号重发。"
          : "：</strong>") +
        delivs
          .map(function (d) {
            if (d.status === "sent") {
              return esc(d.channel_label || d.channel) + " 已送达（" + d.latency_ms + "ms）";
            }
            if (d.status === "partial") {
              return esc(d.channel_label || d.channel) + " 部分成功（" + esc(d.error) + "）";
            }
            if (d.status === "unconfirmed") {
              return esc(d.channel_label || d.channel) + " 待核实（" + esc(d.error || "投递超时") + "）";
            }
            return esc(d.channel_label || d.channel) + " 失败（" + esc(d.error || "未知原因") + "）";
          })
          .join(" · ");

      if (res.status === "sent" && key === state.testSendIdempotencyKey) {
        state.testSendIdempotencyKey = null;
        state.uploadedFiles.forEach(function (item) {
          if (item.previewUrl) URL.revokeObjectURL(item.previewUrl);
        });
        state.uploadedFiles = [];
        renderThumbs();
      }
    } catch (err) {
      if (err === staleRequest) return;
      box.className = "alert alert-err top-gap";
      box.textContent = err.message;
      return;
    } finally {
      if (state.activeSend === send) {
        state.activeSend = null;
        state.testSendInFlight = false;
        btn.disabled = false;
        btn.textContent = "立即发送测试图文";
      }
    }
    try {
      await Promise.all([loadMe(), loadBindingsAndGroups()]);
      if (state.activeTab === "history") await loadHistory(true);
    } catch (err) {
      if (err === staleRequest) return;
      toast("数据刷新失败，请稍后手动刷新");
    }
  }

  // ------------------------------------------------------------------
  // Tab 3: History & Temp Media
  // ------------------------------------------------------------------

  function renderHistoryChannelOptions() {
    const sel = $("histChannelFilter");
    const cur = sel.value;
    const opts = ['<option value="">全部通道与群组</option>'];
    [
      ["wecom", "微信"],
      ["dingtalk", "钉钉"],
      ["feishu", "飞书"],
      ["email", "邮件"],
    ].forEach(function (pair) {
      opts.push('<option value="' + pair[0] + '">' + pair[1] + "</option>");
    });
    state.groups.forEach(function (g) {
      opts.push(
        '<option value="group:' +
          esc(g.slug) +
          '">' +
          esc(PLATFORM_NAMES[g.platform] || "群") +
          " · " +
          esc(g.name) +
          "</option>"
      );
    });
    sel.innerHTML = opts.join("");
    sel.value = cur;
  }

  async function loadHistory(propagate) {
    const ch = $("histChannelFilter").value;
    const st = $("histStatusFilter").value;
    const params = new URLSearchParams();
    if (ch) params.set("channel", ch);
    if (st) params.set("status", st);
    try {
      const res = await api("/api/ui/messages?" + params.toString());
      state.messages = res.messages || [];
      renderHistory();
    } catch (err) {
      if (err === staleRequest) return;
      if (propagate === true) throw err;
      $("historyList").innerHTML = '<div class="alert alert-err">' + esc(err.message) + "</div>";
    }
  }

  function renderHistory() {
    const box = $("historyList");
    if (!state.messages.length) {
      box.innerHTML =
        '<div class="empty-box"><strong>还没有推送记录</strong>' +
        '<p class="hint">绑定通道或添加群组后，去发送你的第一条文字或原图测试通知吧。</p>' +
        '<button type="button" class="btn btn-primary btn-sm" id="btnEmptyGoTest">去发第一条测试图文</button></div>';
      const btn = $("btnEmptyGoTest");
      if (btn) {
        btn.addEventListener("click", function () {
          setMainTab("api");
        });
      }
      return;
    }

    box.innerHTML = state.messages
      .map(function (m) {
        const badges = (m.deliveries || [])
          .map(function (d) {
            if (d.status === "sent") {
              return (
                '<span class="badge badge-ok">' +
                esc(d.channel_label || d.channel) +
                " 送达 " +
                d.latency_ms +
                "ms</span>"
              );
            }
            if (d.status === "partial") {
              return '<span class="badge badge-warn">' + esc(d.channel_label || d.channel) +
                " 部分成功，" + esc(d.error || "请勿重复发送") + "</span>";
            }
            if (d.status === "skipped") {
              return '<span class="badge badge-warn">' + esc(d.channel_label || d.channel) + " 已暂停</span>";
            }
            if (d.status === "unconfirmed") {
              return (
                '<span class="badge badge-warn">' +
                esc(d.channel_label || d.channel) +
                " 待核实：" +
                esc(d.error || "接收情况待核实") +
                "</span>"
              );
            }
            return (
              '<span class="badge badge-err">' +
              esc(d.channel_label || d.channel) +
              " 失败：" +
              esc(d.error || "异常") +
              "</span>"
            );
          })
          .join("");

        const mediaRows = (m.media || [])
          .map(function (mf) {
            if (!mf.alive) {
              return '<span class="badge badge-idle">原图已销毁或已过期</span>';
            }
            return (
              '<div class="media-pill">' +
              '<img src="/m/' +
              esc(mf.token) +
              '" alt="通知原图" />' +
              '<div><div class="hint" data-expires-at="' +
              esc(mf.expires_at) +
              '">' +
              esc(formatRemain(mf.remaining_seconds)) +
              '</div><button type="button" class="btn btn-xs btn-danger" data-destroy-media="' +
              esc(mf.token) +
              '">立即销毁图片</button></div>' +
              "</div>"
            );
          })
          .join("");

        const msgBadge =
          m.status === "unconfirmed"
            ? '<span class="badge badge-warn">待核实</span>'
            : "";

        return (
          '<div class="hist-item">' +
          '<div class="hist-top">' +
          '<div class="hist-title">' +
          esc(m.title) +
          "</div>" +
          '<span class="hint">' +
          esc(formatIsoLocal(m.created_at)) +
          " · " +
          esc(SOURCE_NAMES[m.source] || m.source) +
          "</span>" +
          "</div>" +
          '<div class="hist-body">' +
          esc(m.body_preview) +
          "</div>" +
          '<div class="hist-row">' +
          msgBadge +
          badges +
          "</div>" +
          (mediaRows ? '<div class="hist-media-row">' + mediaRows + "</div>" : "") +
          "</div>"
        );
      })
      .join("");
    ensureHistoryTicker();
    updateLiveMediaCountdowns();
  }

  // ------------------------------------------------------------------
  // Tab 4: Admin Panel (admin only)
  // ------------------------------------------------------------------

  async function loadAdminOverview() {
    if (!state.user || state.user.role !== "admin") return;
    try {
      const data = await api("/api/admin/overview");
      state.admin = data;
      renderAdminPanel(data);
    } catch (err) {
      if (err === staleRequest) return;
      toast(err.message);
    }
  }

  function renderAdminPanel(data) {
    $("adminEgressIp").textContent = data.egress_ip || "198.51.100.20";
    $("adminWecomCb").textContent = data.callbacks.wecom;
    $("adminFeishuCb").textContent = data.callbacks.feishu;
    $("adminFeishuOauthCb").textContent = data.callbacks.feishu_oauth;

    const q = data.quotas;
    const wecomPct = Math.min(100, Math.round((q.wecom_bound / q.wecom_limit) * 100));
    const feishuPct = Math.min(100, Math.round((q.feishu_monthly_calls / q.feishu_monthly_limit) * 100));
    const mediaMb = q.media.total_mb || 0;
    const mb = 1024 * 1024;
    const capacityMb = data.media_max_total_bytes / mb;
    const mediaPct = Math.min(100, 100 * data.media_total_bytes / data.media_max_total_bytes);

    $("adminQuotaCards").innerHTML =
      '<div class="card">' +
      '<div class="ch-meta">微信个人版企业微信成员水位</div>' +
      '<div class="quota-num">' +
      q.wecom_bound +
      " / " +
      q.wecom_limit +
      " 人</div>" +
      '<progress class="quota-progress" value="' +
      wecomPct +
      '" max="100"></progress>' +
      '<div class="hint">未认证免费版上限 100 人，固定出口 IP ' +
      esc(data.egress_ip) +
      "</div></div>" +
      '<div class="card">' +
      '<div class="ch-meta">飞书免费组织人数 / 本月调用</div>' +
      '<div class="quota-num">' +
      q.feishu_bound +
      " / " +
      q.feishu_limit +
      " 人 · " +
      q.feishu_monthly_calls +
      " / " +
      q.feishu_monthly_limit +
      " 次</div>" +
      '<progress class="quota-progress" value="' +
      feishuPct +
      '" max="100"></progress>' +
      '<div class="hint">自然月 1 日重置 1 万次免费调用额度</div></div>' +
      '<div class="card">' +
      '<div class="ch-meta">临时图床占用 / 过期策略</div>' +
      '<div class="quota-num">' +
      mediaMb + " / " + capacityMb +
      " MB · " +
      q.media.active_count +
      " 张 · " +
      data.settings.media_ttl_hours +
      " 小时销毁</div>" +
      '<progress class="quota-progress quota-progress-ok" value="' +
      mediaPct +
      '" max="100"></progress>' +
      '<div class="hint">磁盘可用 ' + Math.floor(data.disk_free_bytes / mb) + ' MB，每小时清理过期图片</div></div>';

    renderProviderCards(data.providers);
    renderInvitesList(data.invites || [], data.base_url);
    renderUsersList(data.users || []);

    $("setTotalMb").value = capacityMb;
    $("setUserMb").value = data.media_max_user_bytes / mb;
    $("setFreeMb").value = data.media_min_free_disk_bytes / mb;
    $("setHourly").value = data.settings.rate_limit_hourly;
    $("setDaily").value = data.settings.rate_limit_daily;
    $("setEmailDaily").value = data.settings.rate_limit_email_daily;
    $("setMediaTtl").value = String(data.settings.media_ttl_hours);
  }

  function qrPreview(provider) {
    return '<img width="88" height="88" alt="已上传邀请二维码" src="/api/ui/provider-qr/' +
      esc(provider) + '?t=' + Date.now() + '" />';
  }

  function renderProviderCards(providers) {
    const w = providers.wecom;
    const d = providers.dingtalk;
    const f = providers.feishu;
    const s = providers.smtp;

    function statusTag(p, extraText) {
      if (p.ready) {
        return '<span class="badge badge-ok">' + esc(extraText || "已启用") + "</span>";
      }
      return '<span class="badge badge-idle">未配置</span>';
    }

    const dStream = (d.fields && d.fields.stream) || {};
    const dTag =
      d.ready && dStream.status === "online"
        ? "长连接在线"
        : d.ready && dStream.status === "degraded"
        ? "单聊监听组件未安装"
        : d.ready
        ? "已启用"
        : "";

    $("adminProviderGrid").innerHTML =
      // WeCom
      '<form class="card" data-provider-form="wecom" novalidate>' +
      '<div class="sec-head"><h3 class="sec-title">微信底座（企业微信个人版）</h3>' +
      statusTag(w) +
      "</div>" +
      '<div class="field"><label class="switch-lbl"><input type="checkbox" name="enabled"' +
      (w.enabled ? " checked" : "") +
      " /> 启用微信底座</label></div>" +
      '<div class="field"><label>企业 ID（CorpID）</label><input class="input" name="corp_id" value="' +
      esc(w.fields.corp_id) +
      '" /></div>' +
      '<div class="field"><label>应用编号（AgentID）</label><input class="input" name="agent_id" value="' +
      esc(w.fields.agent_id) +
      '" /></div>' +
      '<div class="field"><label>应用密钥（Secret）</label><input class="input" type="password" name="corp_secret" placeholder="' +
      (w.fields.has_corp_secret ? "已加密保存（留空则保留原密钥）" : "粘贴应用 Secret") +
      '" /></div>' +
      '<div class="field"><label>回调 Token</label><input class="input" type="password" name="callback_token" placeholder="' +
      (w.fields.has_callback_token ? "已加密保存（留空则保留原密钥）" : "粘贴回调 Token") +
      '" /></div>' +
      '<div class="field"><label>回调 EncodingAESKey（43 位）</label><input class="input" type="password" name="encoding_aes_key" placeholder="' +
      (w.fields.has_encoding_aes_key ? "已加密保存（留空则保留原密钥）" : "粘贴 43 位 EncodingAESKey") +
      '" /></div>' +
      '<div class="field"><label>微信插件邀请二维码（' +
      '<span data-qr-preview="wecom">' + (w.has_qr ? qrPreview("wecom") : "未上传") + "</span>" +
      '）</label><input type="file" accept="image/png,image/jpeg,image/webp,image/gif" data-qr-upload="wecom" /></div>' +
      '<div class="action-row"><button type="submit" class="btn btn-primary btn-sm">保存配置</button>' +
      '<button type="button" class="btn btn-sm" data-provider-test="wecom">连通性自检</button></div>' +
      "</form>" +
      // DingTalk
      '<form class="card" data-provider-form="dingtalk" novalidate>' +
      '<div class="sec-head"><h3 class="sec-title">钉钉底座（免费团队内部应用）</h3>' +
      statusTag(d, dTag) +
      "</div>" +
      '<div class="field"><label class="switch-lbl"><input type="checkbox" name="enabled"' +
      (d.enabled ? " checked" : "") +
      " /> 启用钉钉底座</label></div>" +
      '<div class="field"><label>Client ID（AppKey）</label><input class="input" name="client_id" value="' +
      esc(d.fields.client_id) +
      '" /></div>' +
      '<div class="field"><label>机器人编码（RobotCode）</label><input class="input" name="robot_code" value="' +
      esc(d.fields.robot_code) +
      '" /></div>' +
      '<div class="field"><label>Client Secret</label><input class="input" type="password" name="client_secret" placeholder="' +
      (d.fields.has_client_secret ? "已加密保存（留空则保留原密钥）" : "粘贴 Client Secret") +
      '" /></div>' +
      '<div class="field"><label>团队邀请二维码（' +
      '<span data-qr-preview="dingtalk">' + (d.has_qr ? qrPreview("dingtalk") : "未上传") + "</span>" +
      '）</label><input type="file" accept="image/png,image/jpeg,image/webp,image/gif" data-qr-upload="dingtalk" /></div>' +
      '<div class="action-row"><button type="submit" class="btn btn-primary btn-sm">保存配置</button>' +
      '<button type="button" class="btn btn-sm" data-provider-test="dingtalk">连通性自检</button></div>' +
      "</form>" +
      // Feishu
      '<form class="card" data-provider-form="feishu" novalidate>' +
      '<div class="sec-head"><h3 class="sec-title">飞书底座（免费组织自建应用）</h3>' +
      statusTag(f) +
      "</div>" +
      '<div class="field"><label class="switch-lbl"><input type="checkbox" name="enabled"' +
      (f.enabled ? " checked" : "") +
      " /> 启用飞书底座</label></div>" +
      '<div class="field"><label>App ID</label><input class="input" name="app_id" value="' +
      esc(f.fields.app_id) +
      '" /></div>' +
      '<div class="field"><label>App Secret</label><input class="input" type="password" name="app_secret" placeholder="' +
      (f.fields.has_app_secret ? "已加密保存（留空则保留原密钥）" : "粘贴 App Secret") +
      '" /></div>' +
      '<div class="field"><label>Verification Token</label><input class="input" type="password" name="verification_token" placeholder="' +
      (f.fields.has_verification_token ? "已加密保存（留空则保留原密钥）" : "粘贴事件订阅 Verification Token") +
      '" /></div>' +
      '<div class="field"><label>Encrypt Key（可选）</label><input class="input" type="password" name="encrypt_key" placeholder="' +
      (f.fields.has_encrypt_key ? "已加密保存（留空则保留原密钥）" : "如未开启加密可留空") +
      '" /></div>' +
      '<div class="field"><label>飞书组织邀请二维码（' +
      '<span data-qr-preview="feishu">' + (f.has_qr ? qrPreview("feishu") : "未上传") + "</span>" +
      '）</label><input type="file" accept="image/png,image/jpeg,image/webp,image/gif" data-qr-upload="feishu" /></div>' +
      '<div class="action-row"><button type="submit" class="btn btn-primary btn-sm">保存配置</button>' +
      '<button type="button" class="btn btn-sm" data-provider-test="feishu">连通性自检</button></div>' +
      "</form>" +
      // SMTP
      '<form class="card" data-provider-form="smtp" novalidate>' +
      '<div class="sec-head"><h3 class="sec-title">邮件底座（标准 SMTP 发信）</h3>' +
      statusTag(s) +
      "</div>" +
      '<div class="field"><label class="switch-lbl"><input type="checkbox" name="enabled"' +
      (s.enabled ? " checked" : "") +
      " /> 启用邮件底座</label></div>" +
      '<div class="grid-2">' +
      '<div class="field"><label>SMTP 主机</label><input class="input" name="host" placeholder="例如：smtp.qq.com" value="' +
      esc(s.fields.host) +
      '" /></div>' +
      '<div class="field"><label>端口与加密</label><div class="action-row"><input class="input num-sm" type="number" name="port" value="' +
      esc(s.fields.port) +
      '" /><select class="input input-sm" name="mode"><option value="ssl"' +
      (s.fields.mode === "ssl" ? " selected" : "") +
      '>SMTPS 465</option><option value="starttls"' +
      (s.fields.mode === "starttls" ? " selected" : "") +
      ">STARTTLS 587</option></select></div></div></div>" +
      '<div class="grid-2">' +
      '<div class="field"><label>发件账号（Username）</label><input class="input" name="username" value="' +
      esc(s.fields.username) +
      '" /></div>' +
      '<div class="field"><label>授权码 / 密码</label><input class="input" type="password" name="password" placeholder="' +
      (s.fields.has_password ? "已加密保存（留空则保留原密钥）" : "粘贴邮箱授权码或密码") +
      '" /></div></div>' +
      '<div class="grid-2">' +
      '<div class="field"><label>发件人邮箱</label><input class="input" name="from_email" value="' +
      esc(s.fields.from_email) +
      '" /></div>' +
      '<div class="field"><label>发件人名称</label><input class="input" name="from_name" value="' +
      esc(s.fields.from_name) +
      '" /></div></div>' +
      '<div class="grid-2">' +
      '<div class="field"><label>TLS SNI 域名（可选，隧道场景用）</label><input class="input" name="tls_servername" value="' +
      esc(s.fields.tls_servername) +
      '" placeholder="默认留空" /></div>' +
      '<div class="field"><label>证书校验</label><label class="switch-lbl"><input type="checkbox" name="reject_unauthorized"' +
      (s.fields.reject_unauthorized !== false ? " checked" : "") +
      " /> 严格校验证书（推荐）</label></div></div>" +
      '<div class="action-row"><button type="submit" class="btn btn-primary btn-sm">保存配置</button>' +
      '<button type="button" class="btn btn-sm" data-provider-test="smtp">连通性自检</button></div>' +
      "</form>";
  }

  function renderInvitesList(invites, baseUrl) {
    const box = $("inviteList");
    if (!invites.length) {
      box.innerHTML = '<div class="empty-box">暂无邀请码，点击上方按钮生成。</div>';
      return;
    }
    box.innerHTML = invites
      .map(function (inv) {
        const link = (baseUrl || state.baseUrl) + "/?invite=" + encodeURIComponent(inv.code);
        return (
          '<div class="hist-item hist-item-compact">' +
          '<div class="hist-top">' +
          '<div><strong><code>' +
          esc(inv.code) +
          '</code></strong> <span class="hint">' +
          esc(inv.note || "默认邀请码") +
          " · 已用 " +
          inv.used_count +
          "/" +
          inv.max_uses +
          "</span></div>" +
          '<div class="action-row">' +
          (inv.active
            ? '<button type="button" class="btn btn-xs" data-copy-invite="' +
              esc(link) +
              '">复制链接</button>' +
              '<button type="button" class="btn btn-xs btn-danger" data-revoke-invite="' +
              esc(inv.code) +
              '">作废</button>'
            : '<span class="badge badge-idle">' +
              (inv.revoked ? "已作废" : inv.expired ? "已过期" : "已用完") +
              "</span>") +
          "</div></div></div>"
        );
      })
      .join("");
  }

  function renderUsersList(users) {
    const box = $("adminUsersList");
    const cntEl = $("adminUsersCount");
    if (cntEl) {
      cntEl.textContent = "共 " + users.length + " 位账号";
    }
    if (!box) return;
    if (!users.length) {
      box.innerHTML = '<div class="empty-box">暂无已注册账号。</div>';
      return;
    }
    box.innerHTML = users
      .map(function (u) {
        const isSelf = state.user && Number(state.user.id) === Number(u.id);
        const roleBadge =
          u.role === "admin"
            ? '<span class="badge badge-brand">站长</span>'
            : '<span class="badge badge-idle">普通成员</span>';
        const statusBadge = u.disabled
          ? '<span class="badge badge-err">已停用</span>'
          : '<span class="badge badge-ok">正常</span>';
        const boundList = (u.bindings || []).map(function (ch) {
          return CHANNEL_NAMES[ch] || ch;
        });
        const boundText = boundList.length ? "已绑通道：" + boundList.join("、") : "暂未绑定个人通道";
        const grpText = "群组：" + (Number(u.groups_count) || 0) + " 个";
        const actionHtml = isSelf
          ? '<span class="badge badge-idle">当前站长</span>'
          : '<button type="button" class="btn btn-xs ' +
            (u.disabled ? "" : "btn-danger") +
            '" data-user-toggle="' +
            esc(u.id) +
            '" data-next-disabled="' +
            (u.disabled ? "0" : "1") +
            '">' +
            (u.disabled ? "恢复启用" : "停用账号") +
            "</button>";

        return (
          '<div class="hist-item hist-item-compact">' +
          '<div class="hist-top">' +
          '<div class="hist-row"><strong>' +
          esc(u.username) +
          "</strong>" +
          roleBadge +
          statusBadge +
          "</div>" +
          '<div class="action-row">' +
          actionHtml +
          "</div></div>" +
          '<div class="hint">' +
          esc(boundText) +
          " · " +
          esc(grpText) +
          " · 密钥前缀 <code>" +
          esc(u.send_key_prefix || "") +
          "</code> · 注册于 " +
          esc(formatIsoLocal(u.created_at)) +
          "</div></div>"
        );
      })
      .join("");
  }

  // ------------------------------------------------------------------
  // Event Binding
  // ------------------------------------------------------------------

  function bindGlobalEvents() {
    $("setupForm").addEventListener("submit", async function (ev) {
      ev.preventDefault();
      const errEl = $("setupErr");
      errEl.classList.add("hidden");
      const u = $("setupUser").value.trim();
      const p1 = $("setupPass").value;
      const p2 = $("setupPass2").value;
      const tokEl = $("setupToken");
      const setupTok = tokEl ? tokEl.value.trim() : "";
      if (state.setupTokenRequired && !setupTok) {
        errEl.textContent = "请输入服务器生成的一次性建站引导口令。";
        errEl.classList.remove("hidden");
        return;
      }
      if (p1 !== p2) {
        errEl.textContent = "两次输入的密码不一致。";
        errEl.classList.remove("hidden");
        return;
      }
      if (p1.length < 10) {
        errEl.textContent = "密码长度至少需要 10 位。";
        errEl.classList.remove("hidden");
        return;
      }
      try {
        const body = { username: u, password: p1 };
        if (setupTok) body.setup_token = setupTok;
        const res = await api("/api/auth/setup", { method: "POST", body: body });
        state.user = res.user;
        state.csrfToken = res.csrf_token;
        toast("站长账号创建成功");
        await enterMainConsole();
      } catch (err) {
        if (err === staleRequest) return;
        errEl.textContent = err.message;
        errEl.classList.remove("hidden");
      }
    });

    $("authTabLogin").addEventListener("click", function () {
      switchAuthMode("login");
    });
    $("authTabReg").addEventListener("click", function () {
      switchAuthMode("register");
    });

    $("authForm").addEventListener("submit", async function (ev) {
      ev.preventDefault();
      const errEl = $("authErr");
      errEl.classList.add("hidden");
      const u = $("authUser").value.trim();
      const p = $("authPass").value;
      const inv = $("authInvite").value.trim();
      try {
        const url = state.authMode === "register" ? "/api/auth/register" : "/api/auth/login";
        const body = state.authMode === "register" ? { username: u, password: p, invite_code: inv } : { username: u, password: p };
        const res = await api(url, { method: "POST", body: body });
        state.user = res.user;
        state.csrfToken = res.csrf_token;
        toast(state.authMode === "register" ? "注册成功，已自动生成你的专属推送密钥" : "登录成功");
        await enterMainConsole();
      } catch (err) {
        if (err === staleRequest) return;
        errEl.textContent = err.message;
        errEl.classList.remove("hidden");
      }
    });

    $("btnLogout").addEventListener("click", async function () {
      try {
        const logout = request("/api/auth/logout", { method: "POST" });
        endSession();
        await logout;
      } catch (_e) {
        // ignore
      }
      if (!state.user) toast("已安全退出登录");
    });

    $("mainNav").addEventListener("click", function (ev) {
      const btn = ev.target.closest("[data-tab]");
      if (btn) setMainTab(btn.getAttribute("data-tab"));
    });

    $("btnCloseModal").addEventListener("click", closeModal);
    $("appModal").addEventListener("click", function (ev) {
      if (ev.target === $("appModal")) closeModal();
    });

    // Personal channel actions
    $("channelGrid").addEventListener("click", async function (ev) {
      const bindBtn = ev.target.closest("[data-bind-ch]");
      if (bindBtn) {
        openBindModal(bindBtn.getAttribute("data-bind-ch"));
        return;
      }
      const unbindBtn = ev.target.closest("[data-unbind-ch]");
      if (unbindBtn) {
        const ch = unbindBtn.getAttribute("data-unbind-ch");
        try {
          await api("/api/ui/bindings/" + ch, { method: "DELETE" });
          await loadBindingsAndGroups();
          toast("已解除该通道绑定");
        } catch (err) {
          if (err === staleRequest) return;
          toast(err.message);
        }
      }
    });

    $("channelGrid").addEventListener("change", async function (ev) {
      const cb = ev.target.closest("[data-toggle-ch]");
      if (!cb) return;
      const ch = cb.getAttribute("data-toggle-ch");
      try {
        await api("/api/ui/bindings/" + ch, {
          method: "PATCH",
          body: { is_default: cb.checked, status: cb.checked ? "active" : "disabled" },
        });
        await loadBindingsAndGroups();
        toast(cb.checked ? "已开启默认接收" : "已暂停该通道接收");
      } catch (err) {
        if (err === staleRequest) return;
        toast(err.message);
      }
    });

    // Multi-group push actions
    $("btnAddGroup").addEventListener("click", function () {
      openGroupModal(null);
    });

    $("groupList").addEventListener("click", async function (ev) {
      const editBtn = ev.target.closest("[data-group-edit]");
      if (editBtn) {
        const id = Number(editBtn.getAttribute("data-group-edit"));
        const g = state.groups.find(function (x) {
          return x.id === id;
        });
        if (g) openGroupModal(g);
        return;
      }
      const toggleBtn = ev.target.closest("[data-group-toggle]");
      if (toggleBtn) {
        const id = Number(toggleBtn.getAttribute("data-group-toggle"));
        const nextStatus = toggleBtn.getAttribute("data-next-status");
        try {
          await api("/api/ui/groups/" + id, { method: "PATCH", body: { status: nextStatus } });
          await loadBindingsAndGroups();
          toast(nextStatus === "active" ? "群组已恢复启用" : "群组已暂停接收");
        } catch (err) {
          if (err === staleRequest) return;
          toast(err.message);
        }
        return;
      }
      const testBtn = ev.target.closest("[data-group-test]");
      if (testBtn) {
        const id = Number(testBtn.getAttribute("data-group-test"));
        testBtn.disabled = true;
        try {
          const res = await api("/api/ui/groups/" + id + "/test", { method: "POST" });
          const detail = (res.deliveries || [])[0] || {};
          toast(res.status === "sent" ? "单群测发已送达" :
            res.status === "unconfirmed" ? "单群测发待核实：平台未返回明确确认，请先到群内查看，勿盲目重发" :
            res.status === "partial" ? "单群测发部分成功，请先到群内查看，勿盲目重发" :
            "单群测发失败：" + (detail.error || "请查看状态提示"));
          try {
            await loadBindingsAndGroups();
          } catch (_e) {
            // Keep the delivery receipt visible.
          }
        } catch (err) {
          if (err === staleRequest) return;
          toast(err.message);
        } finally {
          testBtn.disabled = false;
        }
        return;
      }
      const delBtn = ev.target.closest("[data-group-del]");
      if (delBtn) {
        const id = Number(delBtn.getAttribute("data-group-del"));
        try {
          await api("/api/ui/groups/" + id, { method: "DELETE" });
          await loadBindingsAndGroups();
          toast("已删除该群组");
        } catch (err) {
          if (err === staleRequest) return;
          toast(err.message);
        }
      }
    });

    $("groupList").addEventListener("change", async function (ev) {
      const cb = ev.target.closest("[data-group-default]");
      if (!cb) return;
      const id = Number(cb.getAttribute("data-group-default"));
      try {
        await api("/api/ui/groups/" + id, { method: "PATCH", body: { is_default: cb.checked } });
        await loadBindingsAndGroups();
        toast(cb.checked ? "已设为默认接收群" : "已取消默认接收");
      } catch (err) {
        if (err === staleRequest) return;
        toast(err.message);
      }
    });

    // Tab 2: API key, snippets & test send
    $("btnToggleKey").addEventListener("click", async function () {
      if (!state.keyVisible) {
        try {
          const res = await api("/api/ui/send-key");
          state.revealedKey = res.send_key;
          state.keyVisible = true;
          $("sendKeyDisplay").textContent = res.send_key;
          renderCodeSnippet();
        } catch (err) {
          if (err === staleRequest) return;
          toast(err.message);
        }
      } else {
        state.keyVisible = false;
        $("sendKeyDisplay").textContent = state.user.send_key_prefix;
        renderCodeSnippet();
      }
    });

    $("btnCopyKey").addEventListener("click", async function () {
      try {
        if (!state.revealedKey) {
          const res = await api("/api/ui/send-key");
          state.revealedKey = res.send_key;
        }
        copyText(state.revealedKey, "已复制专属推送密钥");
      } catch (err) {
        if (err === staleRequest) return;
        toast(err.message);
      }
    });

    $("btnResetKey").addEventListener("click", openResetKeyModal);

    document.querySelectorAll("[data-code-tab]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        state.codeTab = Number(this.getAttribute("data-code-tab"));
        renderCodeSnippet();
      });
    });

    $("btnCopyCode").addEventListener("click", function () {
      copyText($("codeSnippet").textContent, "已复制调用代码示例");
    });

    $("btnJumpBindings").addEventListener("click", function () {
      setMainTab("bindings");
    });

    $("testSendForm").addEventListener("input", function () {
      state.testSendIdempotencyKey = null;
    });
    $("testChannelChecks").addEventListener("change", function () {
      state.testSendIdempotencyKey = null;
      state.testSelection = Array.from(this.querySelectorAll("input:checked"), el => el.value);
      renderCodeSnippet();
    });

    $("imgInput").addEventListener("change", function () {
      handleSelectedFiles(this.files);
    });

    const dz = $("imgDropzone");
    dz.addEventListener("dragover", function (ev) {
      ev.preventDefault();
      dz.classList.add("dragover");
    });
    dz.addEventListener("dragleave", function () {
      dz.classList.remove("dragover");
    });
    dz.addEventListener("drop", function (ev) {
      ev.preventDefault();
      dz.classList.remove("dragover");
      handleSelectedFiles(ev.dataTransfer.files);
    });

    $("thumbList").addEventListener("click", function (ev) {
      const btn = ev.target.closest("[data-remove-img]");
      if (!btn) return;
      const idx = Number(btn.getAttribute("data-remove-img"));
      state.testSendIdempotencyKey = null;
      const removed = state.uploadedFiles.splice(idx, 1);
      if (removed[0]) URL.revokeObjectURL(removed[0].previewUrl);
      renderThumbs();
    });

    $("thumbList").addEventListener("input", function (ev) {
      const inp = ev.target.closest("[data-img-desc]");
      if (!inp) return;
      const idx = Number(inp.getAttribute("data-img-desc"));
      if (state.uploadedFiles[idx]) {
        state.uploadedFiles[idx].description = inp.value;
      }
    });

    $("testSendForm").addEventListener("submit", handleTestSendSubmit);

    // Tab 3: History filters & media destroy
    $("histChannelFilter").addEventListener("change", loadHistory);
    $("histStatusFilter").addEventListener("change", loadHistory);
    $("btnRefreshHistory").addEventListener("click", loadHistory);

    $("historyList").addEventListener("click", async function (ev) {
      const btn = ev.target.closest("[data-destroy-media]");
      if (!btn) return;
      const token = btn.getAttribute("data-destroy-media");
      btn.disabled = true;
      try {
        const result = await api("/api/ui/media/" + encodeURIComponent(token), { method: "DELETE" });
        toast(result.file_deleted ? "图片已彻底销毁，原链接立即失效" : "图片链接已失效，磁盘文件待自动清理重试");
        await loadHistory();
      } catch (err) {
        if (err === staleRequest) return;
        toast(err.message);
        btn.disabled = false;
      }
    });

    // Tab 4: Admin events
    $("adminCallbackBanner").addEventListener("click", function (ev) {
      const btn = ev.target.closest("[data-copy-target]");
      if (!btn) return;
      const target = $(btn.getAttribute("data-copy-target"));
      if (target) copyText(target.textContent.trim(), "已复制：" + target.textContent.trim());
    });

    $("adminProviderGrid").addEventListener("submit", async function (ev) {
      const form = ev.target.closest("[data-provider-form]");
      if (!form) return;
      ev.preventDefault();
      const provider = form.getAttribute("data-provider-form");
      const payload = {};
      form.querySelectorAll("input[name], select[name]").forEach(function (el) {
        if (el.type === "checkbox") payload[el.name] = el.checked;
        else payload[el.name] = el.value;
      });
      try {
        await api("/api/admin/providers/" + provider, { method: "PUT", body: payload });
        toast("底座配置已加密保存");
        await Promise.all([loadAdminOverview(), loadBindingsAndGroups()]);
      } catch (err) {
        if (err === staleRequest) return;
        toast(err.message);
      }
    });

    $("adminProviderGrid").addEventListener("click", async function (ev) {
      const btn = ev.target.closest("[data-provider-test]");
      if (!btn) return;
      const provider = btn.getAttribute("data-provider-test");
      btn.disabled = true;
      btn.textContent = "自检中...";
      try {
        const res = await api("/api/admin/providers/" + provider + "/test", { method: "POST" });
        toast(res.message || "连通性自检通过");
      } catch (err) {
        if (err === staleRequest) return;
        toast(err.message);
      } finally {
        btn.disabled = false;
        btn.textContent = "连通性自检";
      }
    });

    $("adminProviderGrid").addEventListener("change", async function (ev) {
      const input = ev.target.closest("[data-qr-upload]");
      if (!input || !input.files || !input.files[0]) return;
      const provider = input.getAttribute("data-qr-upload");
      const fd = new FormData();
      fd.append("file", input.files[0], input.files[0].name);
      try {
        await api("/api/admin/providers/" + provider + "/qr", { method: "POST", body: fd });
        const preview = input.closest("form").querySelector("[data-qr-preview]");
        preview.innerHTML = qrPreview(provider);
        state.admin.providers[provider].has_qr = true;
        toast("邀请二维码已上传保存");
      } catch (err) {
        if (err === staleRequest) return;
        toast(err.message);
      } finally {
        input.value = "";
      }
    });

    $("inviteCreateForm").addEventListener("submit", async function (ev) {
      ev.preventDefault();
      try {
        const res = await api("/api/admin/invites", {
          method: "POST",
          body: {
            note: $("invNote").value.trim(),
            max_uses: Number($("invMaxUses").value || 5),
            expires_hours: Number($("invHours").value || 168),
          },
        });
        $("invNote").value = "";
        toast("已生成邀请码：" + res.invite.code);
        await loadAdminOverview();
      } catch (err) {
        if (err === staleRequest) return;
        toast(err.message);
      }
    });

    $("inviteList").addEventListener("click", async function (ev) {
      const copyBtn = ev.target.closest("[data-copy-invite]");
      if (copyBtn) {
        copyText(copyBtn.getAttribute("data-copy-invite"), "已复制邀请注册链接");
        return;
      }
      const revBtn = ev.target.closest("[data-revoke-invite]");
      if (revBtn) {
        const code = revBtn.getAttribute("data-revoke-invite");
        try {
          await api("/api/admin/invites/" + encodeURIComponent(code) + "/revoke", { method: "POST" });
          toast("已作废邀请码 " + code);
          await loadAdminOverview();
        } catch (err) {
          if (err === staleRequest) return;
          toast(err.message);
        }
      }
    });

    $("settingsForm").addEventListener("submit", async function (ev) {
      ev.preventDefault();
      try {
        await api("/api/admin/settings", {
          method: "PUT",
          body: {
            rate_limit_hourly: Number($("setHourly").value),
            rate_limit_daily: Number($("setDaily").value),
            rate_limit_email_daily: Number($("setEmailDaily").value),
            media_ttl_hours: Number($("setMediaTtl").value),
            media_max_total_bytes: Number($("setTotalMb").value) * 1048576,
            media_max_user_bytes: Number($("setUserMb").value) * 1048576,
            media_min_free_disk_bytes: Number($("setFreeMb").value) * 1048576,
          },
        });
        toast("防刷限流与图床保留规则已更新");
        await Promise.all([loadAdminOverview(), loadMe()]);
      } catch (err) {
        if (err === staleRequest) return;
        toast(err.message);
      }
    });

    $("adminUsersList").addEventListener("click", async function (ev) {
      const btn = ev.target.closest("[data-user-toggle]");
      if (!btn) return;
      const uid = Number(btn.getAttribute("data-user-toggle"));
      const nextDisabled = btn.getAttribute("data-next-disabled") === "1";
      btn.disabled = true;
      try {
        await api("/api/admin/users/" + uid, {
          method: "PATCH",
          body: { disabled: nextDisabled },
        });
        toast(nextDisabled ? "已停用该成员账号（会话与密钥已失效）" : "已恢复启用该成员账号");
        await loadAdminOverview();
      } catch (err) {
        if (err === staleRequest) return;
        toast(err.message);
        btn.disabled = false;
      }
    });
  }

  bindGlobalEvents();
  bootstrap();
})();

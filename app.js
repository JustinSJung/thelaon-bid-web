"use strict";
(() => {
  let snapshot = null,
    password = null,
    offset = 0,
    selected = null;
  const $ = (s) => document.querySelector(s);
  const el = (tag, text, cls) => {
    const n = document.createElement(tag);
    if (text != null) n.textContent = text;
    if (cls) n.className = cls;
    return n;
  };
  const money = (value) =>
    value == null
      ? "확인 전"
      : new Intl.NumberFormat("ko-KR", { maximumFractionDigits: 0 }).format(
          Number(value),
        ) + "원";
  const date = (value) =>
    value && Number.isFinite(Date.parse(value))
      ? new Intl.DateTimeFormat("ko-KR", {
          dateStyle: "short",
          timeStyle: "short",
          timeZone: "Asia/Seoul",
        }).format(new Date(value))
      : "확인 필요";
  const b64 = (s) => {
    const binary = atob(s), bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes;
  };
  const clear = (n) => {
    n.replaceChildren();
    return n;
  };
  function link(url, text) {
    const n = el("a", text);
    try {
      const u = new URL(url);
      if (!["http:", "https:"].includes(u.protocol))
        return el("span", "출처 확인 필요");
      n.href = u.href;
      n.target = "_blank";
      n.rel = "noopener noreferrer";
    } catch {
      return el("span", "출처 확인 필요");
    }
    return n;
  }
  function table(headers, rows) {
    const t = el("table"),
      h = el("tr");
    headers.forEach((s) => h.append(el("th", s)));
    const th = el("thead");
    th.append(h);
    t.append(th);
    const b = el("tbody");
    for (const values of rows) {
      const r = el("tr");
      values.forEach((v) => {
        const td = el("td");
        td.append(v instanceof Node ? v : el("span", v ?? "확인 전"));
        r.append(td);
      });
      b.append(r);
    }
    t.append(b);
    return t;
  }
  function list(root, values) {
    const ul = el("ul");
    values.forEach((v) => ul.append(el("li", v)));
    root.append(ul);
  }
  let encryptedPromise = null, encryptedAt = 0;
  function encryptedSnapshot(refresh = false) {
    if (!encryptedPromise || refresh || Date.now() - encryptedAt > 5 * 60 * 1000) {
      encryptedAt = Date.now();
      const pending = fetch("./snapshot.enc.json", {
        cache: "no-cache", credentials: "omit", referrerPolicy: "no-referrer",
      }).then(async (response) => {
        if (!response.ok) throw new Error("최신 분석 자료가 아직 준비되지 않았습니다.");
        const e = await response.json();
        if (!["thelaon:web:v1", "thelaon:web:v2:gzip"].includes(e.format) || e.iterations !== 600000)
          throw new Error("페이지를 새로고침한 후 다시 열어주세요.");
        return e;
      });
      encryptedPromise = pending;
      pending.catch(() => { if (encryptedPromise === pending) encryptedPromise = null; });
    }
    return encryptedPromise;
  }
  async function decryptData(e,secret) {
    if (!["thelaon:web:v1","thelaon:web:v2:gzip"].includes(e.format) || e.iterations!==600000)throw new Error("자료 형식 확인 필요");
    const base = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(secret),
      "PBKDF2",
      false,
      ["deriveKey"],
    );
    const key = await crypto.subtle.deriveKey(
      {
        name: "PBKDF2",
        hash: "SHA-256",
        salt: b64(e.salt),
        iterations: e.iterations,
      },
      base,
      { name: "AES-GCM", length: 256 },
      false,
      ["decrypt"],
    );
    let data;
    try {
      const bytes = await crypto.subtle.decrypt(
        {
          name: "AES-GCM",
          iv: b64(e.nonce),
          additionalData: new TextEncoder().encode(e.format),
        },
        key,
        b64(e.ciphertext),
      );
      if (e.format === "thelaon:web:v2:gzip") {
        data = await new Response(new Blob([bytes]).stream().pipeThrough(new DecompressionStream("gzip"))).json();
      } else data = JSON.parse(new TextDecoder().decode(bytes));
    } catch {
      throw new Error("접속 암호가 다르거나 자료가 변경됐습니다.");
    }
    return data;
  }
  async function unlock(secret, refresh = false) {
    $("#login-status").textContent = "분석 자료 불러오는 중…";
    const e = await encryptedSnapshot(refresh);
    $("#login-status").textContent = "접속 암호 확인 중…";
    if (e.format === "thelaon:web:v2:gzip" && typeof DecompressionStream !== "function")
      throw new Error("압축 해제를 지원하는 최신 브라우저가 필요합니다.");
    const data = await decryptData(e,secret);
    if (data.version !== 1 || !Array.isArray(data.worklist?.rows))
      throw new Error("검토 자료 형식이 올바르지 않습니다.");
    if(data.details_asset)for(const row of data.worklist.rows)data.details[row.id]={...row,...data.details[row.id]};
    if(historyAbort)historyAbort.abort();historyLoad=null;
    if(detailsAbort)detailsAbort.abort();detailsLoad=null;detailsReady=false;
    historicalIndex = null;
    snapshot = data;
    password = secret;
    $("#password").value = "";
    $("#login-error").textContent = "";
    $("#login-status").textContent = "";
    $("#login").hidden = true;
    $("#login").style.display = "none";
    $("#app").hidden = false;
    render();
  }
  function currentRows() {
    const now = Date.now();
    return snapshot.worklist.rows.map((original) => {
      const row = { ...original };
      const expired = ["application_deadline", "bid_deadline"].filter(
        (k) => row[k] && Date.parse(row[k]) <= now,
      );
      const kstDay = new Date(now + 9 * 3600000).toISOString().slice(0, 10);
      const dateClosed = !row.bid_deadline && row.bid_end_date && row.bid_end_date < kstDay;
      if (expired.length || dateClosed) {
        row.stage = "excluded";
        row.stage_title = "마감·제외";
        row.reason = dateClosed ? "공시 종료일 경과·정확한 시각은 미확인" : expired
          .map((k) => (k === "bid_deadline" ? "투찰 마감" : "참가신청 마감"))
          .join(" / ");
        row.economics = null;
      } else if (
        row.economics &&
        (!Number.isFinite(Date.parse(row.economics.valid_until)) ||
          Date.parse(row.economics.valid_until) <= now)
      ) {
        row.stage = "document_review";
        row.stage_title = "견적 갱신 필요";
        row.economics = null;
        row.reason = "저장된 공급견적의 유효기간이 지났습니다.";
      }
      return row;
    });
  }
  function render() {
    $("#snapshot-time").textContent = date(snapshot.generated_at) + " 기준 자료";
    const age = Date.now() - Date.parse(snapshot.generated_at);
    const failed = snapshot.source_health.filter(
      (r) =>
        r.status !== "success" ||
        !Number.isFinite(Date.parse(r.started_at)) ||
        Date.now() - Date.parse(r.started_at) > 86400000 * 2,
    );
    const kepco = failed.filter((r) => /^kepco/i.test(r.stream || "")), others = failed.length - kepco.length;
    const n = clear($("#freshness")), old = age > 86400000 * 1.5;
    n.hidden = !old && !failed.length;
    n.className = "notice" + (old || others ? " warning" : "");
    if (old) n.append(el("p", "자료가 하루 넘게 갱신되지 않았습니다. 새 공고가 빠져 있을 수 있습니다."));
    if (kepco.length) n.append(el("p", "한전 전자조달(SRM) 공고는 자동으로 받아오지 못하고 있습니다. 한전 입찰은 SRM에서 직접 확인하세요."));
    if (others) n.append(el("p", "일부 기관의 자료를 받지 못했습니다."));
    if (failed.length) { const b = el("button", "자세히", "text-button"); b.onclick = () => switchTab("sources"); n.append(b); }
    const rows = currentRows(), open = rows.filter((r) => r.stage !== "excluded"), root = clear($("#metrics"));
    for (const [label, count, item, due] of [
      ["마감 전 공고", open.length, "all", "all"],
      ["3일 안에 마감", open.filter((r) => dueWithin(r, 3)).length, "all", "3"],
      ["전력량계", open.filter((r) => matchItem(r, "power")).length, "power", "all"],
      ["수도계량기", open.filter((r) => matchItem(r, "water")).length, "water", "all"],
    ]) {
      const b = el("button", null, "metric");
      b.type = "button";
      b.append(el("span", label), el("strong", count.toLocaleString() + "건"));
      b.onclick = () => { resetFilters(); $("#item-filter").value = item; $("#due-filter").value = due; renderRows(); };
      root.append(b);
    }
    renderRows();
    renderSources();
    showAIStatus();
    renderModel();
    renderPolicy();
    renderFeedback();
    if (selected) showDetail(selected);
  }
  const ITEMS={power:/전력량계|적산전력계|전자식전력량|계량기.*전력|전력.*계량기/,water:/수도미터|수도계량|수도용.*계량기|워터미터|수도.*계량기|계량기.*수도/};
  const matchItem=(r,k)=>ITEMS[k].test([r.title,...(r.market_models||[])].join(' '));
  // The deadline that matters next: whichever of application / bid closing is still ahead and comes first.
  function nextDeadline(r) {
    const now = Date.now(), found = [["참가신청", r.application_deadline], ["투찰", r.bid_deadline]]
      .map(([label, v]) => ({ label, at: Date.parse(v) })).filter((d) => d.at > now).sort((a, b) => a.at - b.at);
    if (found.length) return found[0];
    return r.bid_end_date ? { label: "투찰", at: Date.parse(r.bid_end_date + "T23:59:59+09:00"), dayOnly: true } : null;
  }
  const kstDays = (ms) => Math.floor((ms + 9 * 3600000) / 86400000);
  function dueWithin(r, days) { const d = nextDeadline(r); return !!d && kstDays(d.at) - kstDays(Date.now()) <= days; }
  function dueBadge(r) {
    if (r.stage === "excluded") return el("span", "마감", "badge");
    const d = nextDeadline(r);
    if (!d) return el("span", "마감일 확인 필요", "badge");
    const left = kstDays(d.at) - kstDays(Date.now());
    return el("span", d.label + (left <= 0 ? " 오늘 마감" : " D-" + left), "badge" + (left <= 1 ? " urgent" : left <= 3 ? " warn" : ""));
  }
  const shortWon = (v) => {
    v = Math.round(Number(v)); if (!(v > 0)) return "";
    if (v < 10000) return v.toLocaleString() + "원";
    if (v >= 1e12) return (v / 1e12).toFixed(1).replace(/\.0$/, "") + "조원";
    const man = Math.round(v / 10000), eok = Math.floor(man / 10000), rest = man % 10000;
    return (eok ? eok.toLocaleString() + "억" + (rest ? " " : "") : "") + (rest || !eok ? rest.toLocaleString() + "만" : "") + "원";
  };
  // What decides the winner, in plain words. "price" false means a price guide alone cannot settle it.
  const METHODS = [
    [/^수의시담\(2인/, true, "여러 업체 견적 비교", "지정된 업체들에게 견적을 받아 정하는 방식입니다. 누가 견적을 낼 수 있는지 공고문에서 확인하세요."],
    [/^수의시담/, false, "정해진 업체와 협의", "이미 정해진 업체와 가격을 협의하는 방식이라, 새로 참여하기 어려울 수 있습니다."],
    [/^협상/, false, "제안서 평가", "제안서(기술) 점수와 가격을 함께 봅니다. 가격만 잘 써서 이기는 입찰이 아닙니다."],
    [/^경쟁적대화|^종합낙찰/, false, "종합 평가", "가격 말고 다른 항목도 함께 평가합니다. 가격만으로 정해지지 않습니다."],
    [/^다수공급자/, false, "쇼핑몰 단가 계약", "나라장터 쇼핑몰에 단가를 등록하는 계약입니다. 일반 가격 경쟁 입찰과 다릅니다."],
    [/^적격심사/, true, "낮은 가격부터 심사", "가격이 낮은 업체부터 자격을 심사해, 통과하면 낙찰됩니다. 공고문의 ‘낙찰하한율’보다 낮게 쓰면 떨어집니다."],
    [/^제한적최저가/, true, "하한선 위 최저가", "공고문의 ‘낙찰하한율’ 이상에서 가장 낮게 쓴 업체가 낙찰됩니다. 하한율보다 낮으면 떨어집니다."],
    [/^소액수의/, true, "견적 비교", "여러 업체의 견적을 비교하는 소액 구매입니다. 공고문의 하한율 이상에서 가장 낮은 견적이 유리합니다."],
    [/^최저가/, true, "최저가 낙찰", "예정가격 안에서 가장 낮게 쓴 업체가 낙찰됩니다. 손해 보지 않는 선을 먼저 정하세요."],
    [/^규격가격동시|^2단계/, true, "규격 통과 후 최저가", "규격 심사를 통과한 업체 중 가장 낮은 가격이 낙찰됩니다. 규격이 맞는지부터 확인하세요."],
  ];
  function methodOf(r) {
    const name = String(r.award_method || "").split("-")[0], hit = METHODS.find(([p]) => p.test(name));
    return hit ? { name, price: hit[1], short: hit[2], text: hit[3] } : { name, price: true, short: "", text: name ? "공고문에서 낙찰자를 정하는 방법을 확인하세요." : "낙찰자를 정하는 방식이 자료에 없습니다. 공고문에서 확인하세요." };
  }
  const guideAmount = (r) => !r.guide?.basis ? null : r.win ? r.guide.basis * r.win.ratio : r.guide.mid ? r.guide.basis * r.guide.mid / 100 : null;
  const inHundred = (share) => share < .01 ? "100번 중 1번 미만" : `100번 중 약 ${Math.round(share * 100)}번`;
  function resetFilters() {
    for (const s of ["#item-filter", "#due-filter", "#price-filter", "#source-filter", "#maker-filter"]) $(s).value = "all";
    $("#stage").value = "active"; $("#search").value = ""; offset = 0;
  }
  function renderRows() {
    if (!snapshot) return;
    const search = $("#search").value.trim().toLocaleLowerCase(), stage = $("#stage").value,
      item = $("#item-filter").value, due = $("#due-filter").value, price = $("#price-filter").value, source = $("#source-filter").value, maker = $("#maker-filter").value;
    const rows = currentRows().filter(
      (r) =>
        (stage === "all" || r.stage !== "excluded") &&
        (item === "all" || matchItem(r, item)) &&
        (due === "all" || (r.stage !== "excluded" && dueWithin(r, Number(due)))) &&
        (price === "all" || (price === "has" ? r.market_price_count > 0 : price === "win" ? !!r.win : guideAmount(r) > 0)) &&
        (maker === "all" || !r.maker_hint) &&
        (source === "all" || (source === "power" ? r.power_sector : r.source_system === "ALIO API")) &&
        [r.title, r.institution, r.notice_no, ...(r.market_models || [])].join(" ").toLocaleLowerCase().includes(search),
    );
    const sort = $("#sort").value, amount = (r) => Number(r.budget_amount) || Number(r.estimate_ex_vat) || 0,
      rank = new Map(rows.map((r) => [r, sort === "amount" ? -amount(r) : sort === "win" ? -(r.win?.win ?? -1) : sort === "newest" ? -(Date.parse(r.published_at) || 0) : r.stage === "excluded" ? Infinity : nextDeadline(r)?.at ?? 8e15]));
    rows.sort((a, b) => rank.get(a) === rank.get(b) ? 0 : rank.get(a) - rank.get(b));
    offset = Math.min(offset, Math.max(0, Math.floor((rows.length - 1) / 30) * 30));
    $("#count").textContent = rows.length.toLocaleString() + "건";
    $("#reset-filters").hidden = !(search || stage !== "active" || [item, due, price, source, maker].some((v) => v !== "all"));
    $("#page").textContent = (rows.length ? offset + 1 : 0) + "–" + Math.min(offset + 30, rows.length);
    $("#previous").disabled = offset === 0;
    $("#next").disabled = offset + 30 >= rows.length;
    const root = clear($("#rows"));
    for (const row of rows.slice(offset, offset + 30)) {
      const b = el("button", null, "tender" + (selected === row.id ? " selected" : "")), tags = el("span", null, "tags"), m = methodOf(row);
      b.dataset.id = row.id;
      tags.append(dueBadge(row));
      if (m.short) tags.append(el("span", m.short, "badge" + (m.price ? "" : " plain")));
      if (row.maker_hint) tags.append(el("span", "제조업체 대상일 수 있음", "badge warn"));
      if (row.stage === "restriction_review") tags.append(el("span", "참가조건 확인", "badge warn"));
      b.append(tags, el("strong", row.title), el("small", row.institution || "기관 확인 필요"));
      const prices = el("span", null, "row-prices"), money1 = amount(row), g = guideAmount(row);
      prices.append(el("span", money1 ? "예산 " + shortWon(money1) : "예산 미공개"));
      const word = row.win ? "추천" : "참고", percent = row.win ? row.win.ratio * 100 : row.guide?.mid;
      if (m.price && row.guide && percent) prices.append(el("b", g ? `${word} 투찰가 약 ${shortWon(g)}` : `${word} 투찰률 약 ${pct(percent)}`));
      b.append(prices);
      if (row.win && m.price) b.append(el("small", `이 금액이면 과거 비슷한 입찰 ${inHundred(row.win.win)} 이김`, "win-line"));
      if (row.manual_source) b.append(el("small", "직접 넣은 공고 · 원문 확인 필요"));
      b.onclick = () => openDetail(row.id);
      root.append(b);
    }
    if (!rows.length) {
      const box = el("div", null, "empty");
      box.append(el("p", item === "power" ? "지금 올라온 전력량계 공고가 없습니다." : item === "water" ? "지금 올라온 수도계량기 공고가 없습니다." : "조건에 맞는 공고가 없습니다."));
      if (item === "power") box.append(el("p", "한전 전자조달(SRM)에만 올라오는 공고는 여기에 나오지 않을 수 있습니다."));
      if (item !== "all") { const go = el("button", "과거 낙찰로 투찰가 미리 계산해보기"); go.onclick = () => { finderQuery = { ...finderQuery, q: item === "power" ? "전력량계" : "수도 계량기" }; switchTab("finder"); }; box.append(go); }
      root.append(box);
    }
  }
  const narrow = matchMedia("(max-width: 1100px)");
  let listScroll = 0;
  function openDetail(id) {
    selected = id;
    if (narrow.matches && !$("#app").classList.contains("reading")) {
      listScroll = scrollY;
      history.pushState({ detail: true }, "");
      $("#app").classList.add("reading");
    }
    renderRows();
    if (narrow.matches) scrollTo(0, 0); else $("#detail").scrollTop = 0;
    showDetail(id);
  }
  function closeDetail() {
    if (!$("#app").classList.contains("reading")) return;
    $("#app").classList.remove("reading");
    scrollTo(0, listScroll);
  }
  // The phone's back button returns to the list instead of leaving the page.
  window.addEventListener("popstate", closeDetail);
  let detailsLoad=null,detailsAbort=null,detailsReady=false;
  async function loadDetails() {
    if(!snapshot||!snapshot.details_asset||detailsReady)return;
    if(!detailsLoad){
      const active=snapshot,secret=password;detailsAbort=new AbortController();
      detailsLoad=(async()=>{
        if(active.details_asset!=="details.enc.json")throw new Error("공고 상세 형식 확인 필요");
        const response=await fetch("./details.enc.json",{cache:"no-cache",credentials:"omit",referrerPolicy:"no-referrer",signal:detailsAbort.signal});
        if(!response.ok)throw new Error("공고 상세를 불러오지 못했습니다.");
        const bytes=await response.arrayBuffer(),digest=[...new Uint8Array(await crypto.subtle.digest("SHA-256",bytes))].map(b=>b.toString(16).padStart(2,"0")).join("");
        if(digest!==active.details_sha256)throw new Error("자료가 갱신됐습니다. 최신 자료 확인을 눌러주세요.");
        const data=await decryptData(JSON.parse(new TextDecoder().decode(bytes)),secret);
        if(data.version!==1||!data.rows||Array.isArray(data.rows))throw new Error("공고 상세 형식 확인 필요");
        if(snapshot===active){for(const [id,row] of Object.entries(data.rows))if(active.details[id])Object.assign(active.details[id],row);for(const row of active.worklist.rows)row.condition_clues=data.rows[row.id]?.worklist_condition_clues||[];detailsReady=true;}
      })();detailsLoad.catch(()=>{if(snapshot===active)detailsLoad=null;});
    }
    await detailsLoad;
  }
  function noticeLinks(root,d) {
    const box=el("div",null,"notice-links");
    for(const entry of d.notice_links||[])if(entry.kind!=="portal")box.append(link(entry.url,entry.label+" ↗"));
    if(!box.childElementCount&&d.source_url)box.append(link(d.source_url,"공고 제공 주소 ↗"));
    const number=d.notice_no||String(d.tender_id||d.id||"").replace(/^[^:]+:/,"");
    if(number){box.append(el("span",`공고번호 ${number}${d.notice_order!=null?" · 차수 "+d.notice_order:""}`));if(!(d.search_links||[]).some(e=>e.copy_text===number&&e.copy_label==="공고번호 복사")){const b=el("button","공고번호 복사");b.type="button";b.onclick=async()=>{try{await navigator.clipboard.writeText(number);b.textContent="복사됨";}catch{b.textContent="위 공고번호를 선택해 복사하세요";}};box.append(b);}}
    if((d.notice_links||[]).some(r=>r.kind==="portal"))box.append(el("small","직접 링크가 빈 화면이거나 초기화면으로 이동하면 해당 사이트에서 위 공고번호로 검색하세요."));
    root.append(box);
    for(const entry of d.search_links||[]) {
      const access=el("div",null,"search-access");access.append(link(entry.url,entry.label+" ↗"));
      if(entry.copy_text){const copy=el("button",entry.copy_label||"검색어 복사");copy.type="button";copy.onclick=async()=>{try{await navigator.clipboard.writeText(entry.copy_text);copy.textContent="복사됨";}catch{copy.textContent="아래 검색어를 선택해 복사하세요";}};access.append(copy,el("span",entry.copy_text,"search-copy-text"));}
      if(entry.hint)access.append(el("small",entry.hint));root.append(access);
    }
  }
  function copyButton(text, label) {
    const b = el("button", label); b.type = "button";
    b.onclick = async () => { try { await navigator.clipboard.writeText(text); b.textContent = "복사했습니다"; } catch { b.textContent = text; } };
    return b;
  }
  function fold(root, title) { const d = el("details", null, "fold"); d.append(el("summary", title)); root.append(d); return d; }
  async function showDetail(id) {
    const active=snapshot;selected=id;
    const back=()=>{const b=el("button","← 목록으로","back");b.type="button";b.onclick=()=>history.back();return b;};
    if(snapshot?.details_asset&&!detailsReady){
      const loading=clear($("#detail"));loading.append(back(),el("p","공고 내용을 불러오는 중…"));
      try{await loadDetails();}catch(e){if(snapshot===active&&selected===id){clear(loading).append(back(),el("p",e.message));const retry=el("button","다시 열기");retry.onclick=()=>showDetail(id);loading.append(retry);}return;}
      if(snapshot!==active||selected!==id)return;
    }
    const row = currentRows().find((r) => r.id === id),
      d = snapshot.details[id];
    if (!row || !d) return;
    const root = clear($("#detail")), m = methodOf(row), tags = el("div", null, "tags");
    tags.append(dueBadge(row));
    if (m.short) tags.append(el("span", m.short, "badge" + (m.price ? "" : " plain")));
    root.append(back(), tags, el("h2", row.title), el("p", row.institution || "기관 확인 필요", "muted"));
    if (row.stage === "excluded") root.append(el("p", "참여할 수 없는 공고입니다: " + row.reason, "notice warning"));
    if (row.manual_source) root.append(el("p", "직접 복사해 넣은 공고입니다. 원문과 다를 수 있으니 확인하세요.", "notice warning"));
    const kv = el("div", null, "kv"), budget = Number(row.budget_amount), estimate = Number(row.estimate_ex_vat);
    for (const [label, value] of [
      ["참가신청 마감", row.application_deadline ? date(row.application_deadline) : null],
      ["투찰 마감", row.bid_deadline ? date(row.bid_deadline) : row.bid_end_date ? row.bid_end_date + " (시각은 원문 확인)" : "원문 확인"],
      ["예산", budget > 0 ? money(budget) : estimate > 0 ? money(estimate) + " (부가세 별도)" : "미공개"],
      ["수량", d.quantity ? d.quantity + " " + (d.unit || "") : "규격서 확인"],
      ["납품 기한", d.delivery_deadline ? date(d.delivery_deadline) : null],
    ]) {
      if (value == null) continue;
      const n = el("div");
      n.append(el("small", label), el("strong", value));
      kv.append(n);
    }
    root.append(kv);
    const number = d.notice_no || String(d.tender_id || d.id || "").replace(/^[^:]+:/, ""), actions = el("div", null, "actions"),
      direct = (d.notice_links || []).find((e) => e.kind !== "portal")?.url || d.source_url;
    if (direct) { const a = link(direct, "공고 원문 보기 ↗"); a.className = "button"; actions.append(a); }
    if (number) actions.append(copyButton(number, "공고번호 복사"));
    root.append(actions);

    renderBidGuide(root,row,d,m);

    root.append(el("h3", "참여하기 전에 확인하세요"));
    const checks = el("ul", null, "checks");
    if (row.maker_hint) checks.append(el("li", row.maker_hint + " 유통업체는 참가하지 못할 수 있으니 공고문의 참가자격부터 확인하세요."));
    checks.append(el("li", "더라온이 참가할 수 있는지: 공고문의 ‘참가자격’에서 제조업체만 가능한지, 지역 제한이 있는지, 등록이 필요한 품목인지 보세요. 이 화면은 참가 가능 여부를 확정하지 못합니다."));
    for (const c of row.condition_clues || []) {
      const li = el("li", "공고에 이런 문구가 있습니다 — " + c.label);
      li.append(el("div", c.excerpt, "quote")); checks.append(li);
    }
    checks.append(el("li", "얼마에 사 올 수 있는지: 투찰하기 전에 공급처 견적을 먼저 받아 손해 보지 않는 금액을 정하세요."));
    root.append(checks);
    if (d.attachments?.length) {
      const files = el("div", null, "files");
      files.append(el("strong", "공고문 · 규격서"));
      for (const a of d.attachments) { const p = el("p"); p.append(link(a.url, a.name || "첨부파일")); files.append(p); }
      root.append(files);
    }

    renderHistory(root,d);
    renderKepcoReference(root,d);

    const buy = fold(root, "얼마에 사 올 수 있을까? · 시장가격과 견적");
    renderMarketDiscovery(buy,d);
    const market = d.market.verified_prices.filter((p) => Date.parse(p.valid_until) > Date.now());
    if (market.length) buy.append(el("h3", "규격·수량까지 맞춰 본 가격"), table(["공급처", "국가", "단가·세금 별도", "출처"], market.map((p) => [p.supplier, p.country, money(p.unit_price), link(p.source, "근거 ↗")])));
    const e = row.economics;
    if (e) {
      const box = el("div", null, "data-card");
      box.append(
        el("strong", "견적으로 계산한 원가"),
        el("p", "공급처 " + e.supplier),
        el("p", "납품원가 " + money(e.total_cost_ex_vat) + " / 필요한 자금 " + money(e.working_capital)),
        el("p", "손해 보지 않는 최소 금액 " + money(e.minimum_viable_bid)),
        el("p", "검토용 투찰안 " + money(e.recommended_bid)),
      );
      buy.append(box);
    }
    buy.append(el("h3", "공급처에 보낼 견적 문의 글"));
    const draft = el("textarea");
    draft.readOnly = true;
    draft.setAttribute("aria-label", "견적 문의 글");
    draft.value =
      "제목: 공급 견적 및 규격 충족 확인 요청 — " +
      row.title +
      "\n\n안녕하세요. 더라온입니다. 아래 물품의 공급 가능 여부와 견적을 요청드립니다.\n\n품목·규격: " +
      (d.spec_text || row.title) +
      "\n수량: " +
      (d.quantity || "[확인 필요]") +
      " " +
      (d.unit || "") +
      "\n납품기한: " +
      (d.delivery_deadline || "[확인 필요]") +
      "\n공고: " +
      (row.source_url || "") +
      "\n\n제조사·모델·원산지, 데이터시트, MOQ·포장단위, 단가·통화·부가세, 견적 유효기간, 재고·납기, 운송·관세 포함 범위, 결제조건, 인증·시험성적서와 공급확약 가능 여부를 부탁드립니다.\n\n더라온\n[담당자 이름·연락처]";
    const copy = el("button", "문의 글 복사");
    copy.onclick = async () => {
      try {
        await navigator.clipboard.writeText(draft.value);
        copy.textContent = "복사했습니다";
      } catch {
        draft.focus();
        draft.select();
        copy.textContent = "선택된 내용을 복사하세요";
      }
    };
    buy.append(draft, copy, el("small", "글만 만들어 드립니다. 메일은 보내지 않습니다."));

    const more = fold(root, "링크가 안 열리거나 원문 조건을 보려면");
    noticeLinks(more,d);
    if (d.eligibility_text) more.append(el("h3", "참가조건 원문"), el("div", d.eligibility_text, "quote"));
    renderSpecification(more,d);
  }
  function renderSources() {
    const root = clear($("#sources"));
    root.append(
      el("h2", "기관별 실제 수집 상태"),
      el(
        "p",
        "아직 전 공공기관의 완전 수집은 완료되지 않았습니다. 실패·미연결은 공고 0건과 구분합니다.",
        "notice",
      ),
      table(
        ["자료", "최근 시도", "조회 종료", "상태", "응답 수"],
        snapshot.source_health.map((r) => [
          r.stream,
          date(r.started_at),
          date(r.end),
          r.status === "success"
            ? "수집 성공"
            : "미완료 · " + (r.detail || r.status),
          r.records,
        ]),
      ),
    );
  }
  function showAIStatus() {
    const failures = (snapshot.last_research_attempts || []).filter(
      (r) => r.status === "failed",
    );
    if (failures.length) {
      const card = el("div", null, "data-card");
      card.append(
        el("h3", "AI 공개 문서 분석"),
        el(
          "p",
          failures[0].detail || "최근 요청 미완료. 결과로 저장하지 않았습니다.",
          "notice warning",
        ),
      );
      $("#sources").append(card);
    }
  }
  function historySummary(r) { const s=el("summary",null,"past");s.append(el("span",r.title||"공고명 미확인"),el("b",historicalHeadline(r)));return s; }
  function historicalHeadline(r) {
    const field=[["base_amount","공고 기초금액"],["estimate_ex_vat","공고 추정가격(세별)"],["budget_amount","공고 배정예산"]].find(([k])=>Number(r[k])>0);
    const award=Number(r.award_amount_ex_vat??r.award_amount_raw),budget=Number(r.budget_amount)||(field?Number(r[field[0]]):0),rate=Number(r.reported_award_rate);
    return `${budget>0?"예산 "+shortWon(budget)+" → ":""}낙찰 ${award>0?shortWon(award):"금액 미확인"}${rate>0&&budget>0&&award/(budget*rate/100)<.2?" (단가)":""}${rate>0?" · 낙찰률 "+pct(rate):""}`;
  }
  function historicalAmounts(root,r) {
    const rows=[["공고 추정가격 · 부가세 별도",money(r.estimate_ex_vat)],["공고 기초금액 · 원문 기준",money(r.base_amount)],["공고 배정예산 · 원문 기준",money(r.budget_amount)],["실제 낙찰금액",money(r.award_amount_ex_vat??r.award_amount_raw)]];
    root.append(table(["금액 구분","금액"],rows),el("p",r.price_basis_verified?"낙찰금액 기준 검토됨 · 수량·규격은 별도 확인":"낙찰금액의 세금·총액/단가 기준 확인 전. 추정가격은 기초금액·예정가격과 구분합니다.","muted"));
    if(Date.parse(r.feature_observed_at)>Date.parse(r.bid_deadline))root.append(el("p","연결 공고의 수집 시점이 입찰 마감 이후입니다. 당시 금액의 변경 여부는 원문과 대조하세요.","muted"));
    if(r.notice_revision_mismatch)root.append(el("p","연결된 공고 차수가 다릅니다. 아래 공고금액은 낙찰 당시 금액으로 확정할 수 없습니다.","notice"));
  }
  function renderModel() {
    const root = clear($("#model")),
      m = snapshot.overview.model;
    const h=snapshot.history_analysis||{},wm=snapshot.win_model||{},n=(v)=>Number(v||0).toLocaleString();
    root.append(el("h2","추천 투찰가 학습 상태"));
    const card=el("div",null,"data-card");root.append(card);
    card.append(el("p",`학습에 쓰는 과거 입찰 ${n((wm.floor_cases||0)+(wm.lowest_cases||0))}건 · ${date(snapshot.generated_at)}에 다시 계산`));
    if(wm.floor)card.append(el("p",`하한율이 있는 입찰: 그 뒤에 나온 ${n(wm.floor.tested)}건에 추천가를 넣어 보니 ${pct(wm.floor.win_share*100)}를 이겼습니다. 운으로 이길 비율은 ${pct(wm.floor.chance_share*100)}입니다.`));
    if(wm.lowest)card.append(el("p",`최저가로 정하는 입찰: 그 뒤에 나온 ${n(wm.lowest.tested)}건 중 ${pct(wm.lowest.win_share*100)}를 이겼습니다.`));
    if(!wm.floor&&!wm.lowest)card.append(el("p","아직 추천가를 낼 만큼 자료가 모이지 않았습니다."));
    card.append(el("small","새 낙찰 자료가 들어오면 웹을 갱신할 때마다 다시 학습합니다. 참가자격과 심사를 통과한다는 전제의 과거 성적입니다."));
    root.append(el("h2","과거 낙찰 찾아보기"),el("p",`모은 낙찰 자료 ${n(h.unique_tenders||snapshot.overview.history)}건 · 우리 투찰 결과 ${n(h.own_records)}건`,"muted"));
    const validation=fold(el("div"),"원가까지 검토한 자료로 따로 학습하는 모델 (아직 사용 안 함)");
    validation.append(el("p",`사람이 규격·수량·세금 기준까지 직접 확인한 자료만 쓰는 별도 모델입니다. 확인된 자료가 ${n(m.accepted_count)}건이라 아직 돌지 않습니다. 추천 투찰가는 이 모델을 쓰지 않으니 0건이어도 괜찮습니다.`));
    const gaps=el("details");gaps.append(el("summary","빠진 이유 자세히"));
    for(const [reason,count] of Object.entries(h.ml_rejected||{}))gaps.append(el("p",`${reason}: ${n(count)}건`));validation.append(gaps);
    const label=el("label","과거 공고명·기관·공고번호 검색"),search=el("input");search.type="search";search.id="history-search";label.className="notice-search";label.append(search);
    const button=el("button","전체 과거자료 불러오기"),status=el("p",null,"muted"),results=el("div");results.id="history-results";root.append(label,button,status,results,validation);
    let loaded=false,limit=20;
    const draw=()=>{
      if(!snapshot||!loaded||!root.isConnected)return;
      const q=search.value.trim().toLocaleLowerCase(),rows=(snapshot.history_index||[]).filter(r=>!q||[r.title,r.institution,r.tender_id,r.product_key].join(" ").toLocaleLowerCase().includes(q));
      rows.sort((a,b)=>String(b.awarded_at||"").localeCompare(String(a.awarded_at||"")));
      clear(results);status.textContent=`${rows.length}건 · ${Math.min(limit,rows.length)}건 표시 · 총액/단가·수량·세금 확인 후 비교`;
      for(const r of rows.slice(0,limit)) {
        const box=el("details");box.append(historySummary(r));
        box.append(el("p",`공고번호 ${(r.tender_id||r.id||"").replace(/^[^:]+:/,"")} · ${r.institution||"기관 미확인"} · 낙찰 ${date(r.awarded_at)}`),el("p",`수량 ${r.quantity||"미확인"} ${r.unit||""} · 참여업체 ${r.participant_count??"미확인"} · 낙찰방식 ${r.award_method||"미확인"}`),el("p",r.price_basis_verified?"금액 기준 검토됨 · 규격·수량 대조 필요":"API 원문 낙찰금액 · 세금·총액/단가 기준 확인 전"));
        historicalAmounts(box,r);
        if(r.market_reference){
          box.append(el("p",`입찰 전 동일 규격·수량 표시가격 ${money(r.market_reference.total_ex_vat)} (부가세 별도) · ${r.market_reference.count}개 출처`));
          if(r.price_basis_verified && r.money_basis==="KRW_EX_VAT_CONTRACT_TOTAL" && Number(r.award_amount_ex_vat)>0 && Number(r.market_reference.total_ex_vat)>0)box.append(el("p",`낙찰금액 / 당시 표시가격 ${(100*Number(r.award_amount_ex_vat)/Number(r.market_reference.total_ex_vat)).toFixed(1)}% · 운송·설치 등 납품원가 별도`));
          for(const source of r.market_reference.sources||[])box.append(link(source.source,"당시 시장가격 출처"));
        }
        else box.append(el("p","당시 비교 가능한 시장가격 미확인 · 현재 가격으로 대신하지 않음","muted"));
        if(r.reported_award_rate!=null)box.append(el("p",`공식 자료의 낙찰률 ${r.reported_award_rate}% · 산식·기준금액 확인 전 · 시장가 대비 비율 아님`));
        noticeLinks(box,r);if(r.source)box.append(link(r.source,"낙찰자료 출처"));
        const d=snapshot.details[r.tender_id];if(d){const b=el("button","연결 공고의 상세·유사 낙찰사례 보기");b.onclick=()=>{switchTab("work");resetFilters();$("#stage").value="all";openDetail(d.id);};box.append(b);}
        results.append(box);
      }
      if(!rows.length)results.append(el("p","일치하는 과거 낙찰자료가 없습니다."));
      if(rows.length>limit){const more=el("button","20건 더 보기");more.onclick=()=>{limit+=20;draw();};results.append(more);}
    };
    button.onclick=async()=>{button.disabled=true;status.textContent="과거자료 불러오는 중…";try{await loadHistory();loaded=true;button.hidden=true;draw();}catch(e){if(root.isConnected)status.textContent=e.message;}finally{button.disabled=false;}};
    search.oninput=()=>{limit=20;if(!loaded)button.click();else draw();};
  }
  function renderPolicy() {
    const root = clear($("#policy")),
      p = snapshot.profile;
    root.append(
      el("h2", p.name + "의 사업 기준"),
      el(
        "p",
        p.address + " · 비제조 유통·납품 · 소상공인 확인서 보유(사용자 진술)",
      ),
      table(
        ["항목", "설정"],
        [
          ["최소 이익금", money(p.minimum_profit_krw)],
          [
            "최소 매출 이익률",
            p.minimum_margin == null
              ? "미정"
              : Number(p.minimum_margin) * 100 + "%",
          ],
          ["건당 매입자금 한도", money(p.maximum_working_capital_krw)],
        ],
      ),
      el(
        "p",
        "기준이 미정이면 이익·자금 조건을 임의로 채워 추천하지 않습니다. 현재 웹 화면은 생성된 분석을 조회하며, 기존 편집 워크벤치에서 입력한 기록은 동기화 후 반영됩니다.",
        "notice",
      ),
    );
  }
  if ($("#intake-form"))
    $("#intake-form").onsubmit = (event) => {
      event.preventDefault();
      const root = $("#intake-error");
      root.textContent = "";
      $("#intake-ready").hidden = true;
      $("#intake-packet").value = "";
      try {
        const values = Object.fromEntries(new FormData(event.currentTarget));
        const source = new URL(values.source_url);
        if (
          source.protocol !== "https:" ||
          source.hostname !== "srm.kepco.net" ||
          source.username ||
          source.password ||
          source.port
        )
          throw new Error("한전 SRM의 HTTPS 원문 주소를 입력하세요.");
        if (
          /;jsessionid=/i.test(source.href) ||
          [
            ...source.searchParams.keys(),
            ...new URLSearchParams(source.hash.slice(1)).keys(),
          ].some((k) =>
            /password|passwd|token|apikey|api_key|cookie|secret|session/i.test(
              k,
            ),
          )
        )
          throw new Error("원문 주소에 인증 정보가 포함돼 있습니다.");
        if (
          /-----BEGIN (?:RSA |EC |ENCRYPTED )?PRIVATE KEY-----|-----BEGIN CERTIFICATE-----/.test(
            values.notice_text,
          )
        )
          throw new Error(
            "공고문만 입력하세요. 인증서·비밀키는 반입하지 않습니다.",
          );
        if (!/^[A-Za-z0-9._-]{3,80}$/.test(values.notice_no))
          throw new Error("공고번호를 확인하세요.");
        if (values.notice_text.trim().length < 20)
          throw new Error(
            "참가조건·규격 등이 포함된 공고문을 20자 이상 입력하세요.",
          );
        for (const key of [
          "published_at",
          "application_deadline",
          "bid_deadline",
          "delivery_deadline",
        ]) {
          const text = values[key];
          values[key] = text
            ? (text.length === 16 ? text + ":00" : text) + "+09:00"
            : null;
        }
        if (
          values.application_deadline &&
          values.bid_deadline &&
          Date.parse(values.application_deadline) >
            Date.parse(values.bid_deadline)
        )
          throw new Error("참가신청 마감과 투찰 마감 순서를 확인하세요.");
        for (const key of ["quantity", "estimate_ex_vat"]) {
          values[key] = values[key] || null;
        }
        const packet = JSON.stringify(
          { version: 1, notices: [values] },
          null,
          2,
        );
        if (new TextEncoder().encode(packet).length > 60000)
          throw new Error(
            "반입 자료가 60KB를 초과했습니다. 공고문을 나눠 준비하세요.",
          );
        $("#intake-packet").value = packet;
        $("#intake-ready").hidden = false;
      } catch (error) {
        root.textContent = error.message;
      }
    };
  if ($("#copy-intake"))
    $("#copy-intake").onclick = async () => {
      const area = $("#intake-packet");
      try {
        await navigator.clipboard.writeText(area.value);
        $("#copy-intake").textContent = "복사했습니다";
      } catch {
        area.focus();
        area.select();
        $("#copy-intake").textContent = "선택된 내용을 복사하세요";
      }
    };
  $("#login-form").onsubmit = async (event) => {
    event.preventDefault();
    const b = $("#unlock");
    b.disabled = true;
    b.textContent = "자료 여는 중…";
    try {
      await unlock($("#password").value);
    } catch (error) {
      $("#login-error").textContent = error.message;
    } finally {
      $("#login-status").textContent = "";
      b.disabled = false;
      b.textContent = "열기 →";
      $("#password").value = "";
    }
  };
  $("#logout").onclick = () => {
    if(historyAbort)historyAbort.abort();historyLoad=null;
    if(detailsAbort)detailsAbort.abort();detailsLoad=null;detailsReady=false;
    historicalIndex = null;
    snapshot = null;
    password = null;
    selected = null;
    $("#app").classList.remove("reading");
    for (const id of [
      "rows",
      "detail",
      "metrics",
      "sources",
      "model",
      "policy",
      "feedback-list", "feedback-candidates", "feedback-context", "feedback-count",
    ])
      clear($("#" + id));
    if ($("#intake-form")) {
      $("#intake-form").reset();
      $("#intake-packet").value = "";
      $("#intake-error").textContent = "";
      $("#intake-ready").hidden = true;
    }
    $("#feedback-search").value="";$("#feedback-form").reset();$("#feedback-form").hidden=true;
    $("#feedback-packet").value="";$("#feedback-ready").hidden=true;$("#feedback-save").removeAttribute("href");$("#feedback-title").textContent="";
    $("#feedback-error").textContent="";
    $("#snapshot-time").textContent = "";
    $("#freshness").textContent = "";
    $("#app").hidden = true;
    $("#login").hidden = false;
    $("#login").style.display = "";
    $("#password").focus();
  };
  $("#reload").onclick = async () => {
    const b = $("#reload");
    b.disabled = true;
    try {
      await unlock(password, true);
    } catch (error) {
      $("#freshness").textContent =
        error.message + " · 기존 자료를 표시합니다.";
    } finally {
      b.disabled = false;
    }
  };
  $("#search").oninput = () => {
    offset = 0;
    renderRows();
  };
  $("#price-filter").onchange = () => { offset = 0; renderRows(); };
  for (const s of ["#due-filter", "#sort", "#maker-filter"]) $(s).onchange = () => { offset = 0; renderRows(); };
  $("#reset-filters").onclick = () => { resetFilters(); renderRows(); };
  $("#item-filter").onchange = () => { offset = 0; renderRows(); };
  $("#source-filter").onchange = () => { offset = 0; renderRows(); };
  $("#stage").onchange = () => {
    offset = 0;
    renderRows();
  };
  $("#previous").onclick = () => {
    offset = Math.max(0, offset - 30);
    renderRows();
    $("#rows").scrollIntoView({ block: "start" });
  };
  $("#next").onclick = () => {
    offset += 30;
    renderRows();
    $("#rows").scrollIntoView({ block: "start" });
  };
  document.querySelectorAll("nav button").forEach(
    (b) =>
      (b.onclick = () => {
        if ($("#app").classList.contains("reading")) { $("#app").classList.remove("reading"); history.replaceState(null, ""); }
        $("#admin-tools").open = !!b.closest("#admin-tools") && !narrow.matches;
        const tab = b.dataset.tab;
        for (const name of ["work", "feedback", "sources", "model", "policy", "intake", "finder"]) {
          const section = $("#" + name);
          if (section) section.hidden = name !== tab;
        }
        document
          .querySelectorAll("nav button")
          .forEach((n) => n.classList.toggle("active", n === b));
        $("#page-title").textContent = {
          work: "입찰 공고",
          feedback: "내 투찰 기록",
          sources: "자료 수집 상태",
          model: "과거 낙찰 자료",
          policy: "사업 기준",
          intake: "한전 공고 직접 넣기",
          finder: "투찰가 계산",
        }[tab];
        scrollTo(0, 0);
        if (tab === "finder") renderFinder();
      }),
  );
  const outcomeNames = {submitted:"결과 기다리는 중",won:"낙찰",lost:"떨어짐",invalid:"무효·자격 탈락",cancelled:"공고 취소",no_award:"유찰",withdrawn:"철회"};
  const localTime = (value) => new Date(Date.parse(value || new Date().toISOString()) + 9*3600000).toISOString().slice(0,16);
  const isoKst = (value) => value ? value + ":00+09:00" : null;
  function switchTab(name) { document.querySelector(`nav [data-tab="${name}"]`).click(); }
  function resultFields() {
    const f=$("#feedback-form"), result=["won","lost"].includes(f.elements.status.value);
    $("#feedback-result").hidden=!result;$("#feedback-result").disabled=!result;
    for(const key of ["winning_amount","awarded_at","result_source"])f.elements[key].required=result && f.elements.result_verified.checked;
    const verified=(result&&f.elements.result_verified.checked)||f.elements.fields_verified.checked;
    $("#feedback-reviewer").hidden=!verified;f.elements.reviewer.required=verified;
    if(f.elements.vat_basis.value==="included"&&!f.elements.vat_rate.value)f.elements.vat_rate.value="0.1";
    $("#feedback-tax").hidden=f.elements.vat_basis.value!=="included";
    f.elements.vat_rate.required=f.elements.vat_basis.value==="included";
    f.elements.vat_rate.disabled=f.elements.vat_basis.value!=="included";
  }
  async function chooseFeedback(id, old=null, amount=null) {
    old=old||(snapshot?.outcomes||[]).find(r=>r.opportunity_id===id)||null;
    const active=snapshot;
    if(snapshot?.details_asset&&!detailsReady){
      switchTab("feedback");$("#feedback-error").textContent="선택한 공고 정보 불러오는 중…";
      try{await loadDetails();}catch(e){if(snapshot===active)$("#feedback-error").textContent=e.message;return;}
      if(snapshot!==active)return;
    }
    const d=snapshot.details[id];if(!d)return;
    const f=$("#feedback-form");f.reset();f.hidden=false;
    $("#feedback-title").textContent=d.title;
    const context=clear($("#feedback-context"));
    context.append(el("p",`${d.institution||"발주기관 미확인"} · 투찰 마감 ${date(d.bid_deadline)}`));
    const version=el("details");version.append(el("summary","공고 원문·번호 보기"));noticeLinks(version,d);version.append(el("small",`공고 차수 ${d.notice_order||"미확인"} · 기록 버전 ${old?.revision||d.revision||"미확인"}`));context.append(version);
    if(old && old.revision!==d.revision)context.append(el("p","기록 당시와 현재 공고 버전이 다릅니다. 원문 대조 후 수정하세요."));
    for(const key of ["opportunity_id","revision"])f.elements[key].value=key==="opportunity_id"?id:(old?.revision||d.revision);
    f.elements.submitted_at.value=localTime(old?.submitted_at);
    for(const key of ["own_bid_amount","status","vat_basis","vat_rate","winning_amount","result_source","winner_name","reviewer","reason"])
      if(old?.[key]!=null)f.elements[key].value=old[key];
    for(const key of ["product_key","manufacturer_model","quantity","unit","estimate_ex_vat"])f.elements[key].value=d[key]||"";
    if(amount)f.elements.own_bid_amount.value=amount;
    if(old?.awarded_at)f.elements.awarded_at.value=localTime(old.awarded_at);
    f.elements.result_verified.checked=old?.result_verified===true;
    if(old?.result_candidate && !old.winning_amount){
      f.elements.winning_amount.value=old.result_candidate.award_amount_raw||"";
      if(old.result_candidate.awarded_at)f.elements.awarded_at.value=localTime(old.result_candidate.awarded_at);
    }
    $("#feedback-ready").hidden=true;$("#feedback-error").textContent="";resultFields();switchTab("feedback");f.scrollIntoView({block:"start"});
  }
  function feedbackIdentity(d) {
    return `공고번호 ${String(d.notice_no||d.id||d.opportunity_id||"").replace(/^[^:]+:/,"")} · ${d.institution||"발주기관 미확인"} · 투찰 마감 ${date(d.bid_deadline)} · 수량 ${d.quantity||"미확인"} ${d.unit||""}`;
  }
  function feedbackCandidates() {
    if(!snapshot)return;
    const q=$("#feedback-search").value.trim().toLocaleLowerCase(),root=clear($("#feedback-candidates"));
    const rows=Object.values(snapshot.details).filter(d=>!q||[d.title,d.id,d.notice_no,d.institution].join(" ").toLocaleLowerCase().includes(q));
    const now=Date.now(),distance=d=>Number.isFinite(Date.parse(d.bid_deadline))?Math.abs(Date.parse(d.bid_deadline)-now):Infinity;
    rows.sort((a,b)=>distance(a)-distance(b)||a.id.localeCompare(b.id));
    const limit=q?20:5;
    $("#feedback-count").textContent=`${rows.length}건 · ${Math.min(rows.length,limit)}건 표시${rows.length>limit?" · 공고명이나 번호로 좁혀주세요":""}`;
    for(const d of rows.slice(0,limit)) {
      const box=el("div",null,"data-card");box.append(el("strong",d.title),el("p",feedbackIdentity(d)));
      const old=(snapshot.outcomes||[]).find(r=>r.opportunity_id===d.id),button=el("button",old?"기록 고치기":"이 공고에 투찰했어요");
      button.onclick=async()=>{await chooseFeedback(d.id,old);$("#feedback-form").scrollIntoView({behavior:"smooth",block:"start"});};
      box.append(button);root.append(box);
    }
    if(!rows.length)root.append(el("p","일치하는 공고가 없습니다. 공고번호 또는 제목 일부로 다시 찾아주세요."));
  }
  $("#feedback-search").oninput=feedbackCandidates;
  function renderFeedback() {
    feedbackCandidates();
    const root=clear($("#feedback-list"));
    for(const r of snapshot.outcomes||[]) {
      const card=el("div",null,"data-card"),d=snapshot.details[r.opportunity_id];
      card.append(el("p",feedbackIdentity(d||{...r.snapshot,id:r.opportunity_id})),el("strong",d?.title||r.snapshot?.title||r.opportunity_id),el("p",`${outcomeNames[r.status]||r.status} · 우리 투찰 ${money(r.own_bid_amount)} · 실제 낙찰 ${money(r.winning_amount)}`));
      if(r.result_candidate && !r.result_verified)card.append(el("p","공식 수집자료에서 결과를 찾았습니다. 금액·당사 낙찰 여부를 확인하세요.","notice"));
      const b=el("button","결과 입력·수정");b.onclick=()=>chooseFeedback(r.opportunity_id,r);card.append(b);root.append(card);
    }
    if(!root.childElementCount)root.append(el("p","아직 기록이 없습니다.","muted"));
  }
  function prepareSave(packet, label) {
    const body=JSON.stringify(packet,null,2);
    if(new TextEncoder().encode(body).length>15000)throw new Error("기록이 너무 깁니다. 메모 길이를 줄여주세요.");
    const url=new URL("https://github.com/JustinSJung/thelaon-bid-assistant/issues/new");
    url.searchParams.set("title","[더라온 기록] "+label);url.searchParams.set("body",body);
    $("#feedback-packet").value=body;$("#feedback-save").href=url.href;$("#feedback-ready").hidden=false;
    switchTab("feedback");
    window.open(url.href,"_blank","noopener,noreferrer");
  }
  for(const k of ["result_verified","fields_verified"])$("#feedback-form").elements[k].onchange=resultFields;
  $("#feedback-form").elements.status.onchange=resultFields;
  $("#feedback-form").elements.vat_basis.onchange=resultFields;
  $("#feedback-form").onsubmit=(event)=>{
    event.preventDefault();$("#feedback-error").textContent="";
    try {
      const f=$("#feedback-form"),v=Object.fromEntries(new FormData(f));
      const r={opportunity_id:v.opportunity_id,revision:v.revision,own_bid_amount:v.own_bid_amount,
        submitted_at:isoKst(v.submitted_at),status:v.status,vat_basis:v.vat_basis,vat_rate:v.vat_rate||null,
        reviewer:v.reviewer,result_verified:f.elements.result_verified.checked && ["won","lost"].includes(v.status),reason:v.reason,winner_name:v.winner_name};
      if(Date.parse(r.submitted_at)>Date.now())throw new Error("미래의 투찰은 실제 기록으로 저장할 수 없습니다.");
      if(["won","lost"].includes(v.status)) {
        const u=v.result_source ? new URL(v.result_source) : null;
        if(u && (u.protocol!=="https:"||u.username||u.password||u.hash||/token|secret|password|cookie|session|apikey/i.test(u.search+u.pathname)))throw new Error("인증정보 없는 공개 HTTPS 결과 주소를 입력하세요.");
        if(v.status==="won" && v.winning_amount && Number(v.winning_amount)!==Number(v.own_bid_amount))throw new Error("낙찰금액과 우리 투찰금액을 대조하세요.");
        Object.assign(r,{winning_amount:v.winning_amount,awarded_at:isoKst(v.awarded_at),result_source:v.result_source});
      }
      if(f.elements.fields_verified.checked) {
        if(!v.reviewer||!v.product_key||!v.unit||!(Number(v.quantity)>0)||!(Number(v.estimate_ex_vat)>0))throw new Error("규격 확인에는 담당자·식별값·수량·단위·추정가격이 필요합니다.");
        r.case_fields=Object.fromEntries(["product_key","manufacturer_model","quantity","unit","estimate_ex_vat"].map(k=>[k,v[k]]));r.fields_verified=true;
      }
      prepareSave({version:1,record:r},outcomeNames[r.status]);
    } catch(e){$("#feedback-error").textContent=e.message;}
  };
  let historicalIndex=null,historyLoad=null,historyAbort=null;
  async function loadHistory() {
    if(!snapshot || snapshot.history_index)return;
    if(!historyLoad){
      const active=snapshot,secret=password;historyAbort=new AbortController();
      historyLoad=(async()=>{
        if(active.history_asset!=="history.enc.json")throw new Error("과거 자료 형식을 확인하세요.");
        const response=await fetch("./history.enc.json",{cache:"no-cache",credentials:"omit",referrerPolicy:"no-referrer",signal:historyAbort.signal});
        if(!response.ok)throw new Error("과거 자료를 불러오지 못했습니다.");
        const bytes=await response.arrayBuffer();
        const digest=[...new Uint8Array(await crypto.subtle.digest("SHA-256",bytes))].map(b=>b.toString(16).padStart(2,"0")).join("");
        if(digest!==active.history_sha256)throw new Error("자료가 갱신됐습니다. 최신 자료 확인을 눌러주세요.");
        const data=await decryptData(JSON.parse(new TextDecoder().decode(bytes)),secret);
        if(data.version!==1||!Array.isArray(data.rows))throw new Error("과거 자료 형식 확인 필요");
        if(snapshot===active){active.history_index=data.rows;historicalIndex=null;}
      })();
      historyLoad.catch(()=>{if(snapshot===active)historyLoad=null;});
    }
    await historyLoad;
  }
  const stopWords=new Set(["구매","물품","입찰","공고","납품","제조","설치","공급","계약","긴급","재공고","구입","purchase","supply","라이선스","갱신","유지보수","소프트웨어","구독","저장품","연간","정기","사업","외","등","license","renewal","maintenance","subscription","software","annual","year"]);
  const words=(s)=>new Set(String(s||"").replace(/^\[[^\]]+\]/,"").normalize("NFKC").toLowerCase().replace(/[^a-z0-9가-힣]+/g," ").trim().split(/\s+/).map(w=>{for(let i=0;i<3;i++)w=w.replace(/(?:구매|구입|납품|제작|설치|갱신|유지보수|계약)(?:건)?$/, "");return w;}).filter(w=>w&&!stopWords.has(w)&&!/^\d+(?:년|월|개|식|대|품목|ea|set)?$/.test(w)));
  const tri=(s)=>{const t=[...words(s)].sort().join("");return new Set(Array.from({length:Math.max(0,t.length-2)},(_,i)=>t.slice(i,i+3)));};
  const overlap=(a,b)=>{let same=0;for(const v of a)if(b.has(v))same++;return same/Math.max(1,a.size+b.size-same);};
  const historyKind=(s)=>/라이선스|구독|license|subscription/i.test(s||"")?"license":/유지보수|유지관리|maintenance/i.test(s||"")?"service":"goods";
  function pastPrices(d) {
    if(!historicalIndex)historicalIndex=(snapshot.history_index||[]).map(r=>({r,w:words(r.title),g:tri(r.title)}));
    const w=words(d.title),g=tri(d.title),seen=new Set(),matches=[];
    for(const item of historicalIndex) {
      const r=item.r,key=r.tender_id||r.id;if(!key||key===d.id||seen.has(key))continue;
      let score=Math.max(overlap(w,item.w),overlap(g,item.g));
      const exact=d.product_key&&d.product_key===r.product_key;
      if(!exact&&historyKind(d.title)!==historyKind(r.title))continue;
      if(exact)score=1;
      else if(d.manufacturer_model&&String(d.manufacturer_model).toLowerCase()===String(r.manufacturer_model).toLowerCase())score=.98;
      if(score<.25||r.awarded_at&&Date.parse(r.awarded_at)>Date.now())continue;
      seen.add(key);
      const qualified=!!(exact&&r.reviewed&&r.price_basis_verified&&r.source&&d.unit&&d.unit===r.unit&&Number(d.quantity)>0&&Number(d.quantity)===Number(r.quantity)&&d.contract_scope===r.contract_scope&&d.contract_scope==="fixed_total"&&d.money_basis===r.money_basis&&d.money_basis==="KRW_EX_VAT_CONTRACT_TOTAL"&&Date.now()-Date.parse(r.awarded_at)<=730*86400000&&Date.parse(r.label_available_at)<=Date.now()&&Number.isSafeInteger(Number(r.award_amount_ex_vat))&&Number(r.award_amount_ex_vat)>0);
      matches.push({...r,score,qualified});
    }
    matches.sort((a,b)=>Number(b.qualified)-Number(a.qualified)||b.score-a.score);
    return matches;
  }
  async function renderHistory(parent,d) {
    const root=el("section");root.dataset.historyState="loading";parent.append(root);
    root.append(el("h3","비슷한 품목은 얼마에 낙찰됐나"));
    const loading=el("p","과거 낙찰자료를 불러오는 중…","muted");root.append(loading);
    try{await loadHistory();}catch(e){if(snapshot&&selected===d.id)loading.textContent=e.message;return;}
    if(!snapshot||selected!==d.id||!root.isConnected)return;loading.remove();root.dataset.historyState="ready";
    const rows=pastPrices(d),values=rows.filter(r=>r.qualified).map(r=>Number(r.award_amount_ex_vat)).sort((a,b)=>a-b);
    if(values.length>=3){const mid=Math.floor(values.length/2),median=values.length%2?values[mid]:values[mid-1]/2+values[mid]/2;root.append(el("p",`동일 규격·수량 ${values.length}건의 과거 중앙값 ${money(median)} (부가세 별도). ML 예측·최종 투찰가는 별도입니다.`,"notice"));}
    if(!rows.length)root.append(el("p","연결할 만한 과거 품목을 찾지 못했습니다.","muted"));
    for(const r of rows.slice(0,5)) {
      const box=el("details");box.append(historySummary(r));
      box.append(el("p",r.qualified?"동일 규격·동일 수량·세금 기준 확인된 과거 사례":"제목·모델이 비슷한 참고 사례. 규격·수량·단가/총액·세금 대조 필요"),el("p",`기관 ${r.institution||"미확인"} · 낙찰 ${date(r.awarded_at)} · 수량 ${r.quantity||"미확인"} ${r.unit||""}`));
      historicalAmounts(box,r);noticeLinks(box,r);
      if(r.source)box.append(link(r.source,r.source.includes("data.go.kr")?"공식 수집 API 안내":"개찰결과 출처"));root.append(box);
    }
  }

  // Percentile in the same way as reference_range.py so the web and the backtest agree.
  const quantile=(sorted,q)=>{if(sorted.length===1)return sorted[0];const pos=(sorted.length-1)*q,lo=Math.floor(pos),hi=Math.ceil(pos);return sorted[lo]+(sorted[hi]-sorted[lo])*(pos-lo);};
  const rateOf=(r)=>{const v=Number(r.reported_award_rate);return Number.isFinite(v)&&v>0&&v<=110?v:null;};
  const rangeOf=(values)=>{const v=[...values].sort((a,b)=>a-b);return {count:v.length,low:quantile(v,.05),median:quantile(v,.5),high:quantile(v,.95)};};
  const pct=(n)=>Number(n).toFixed(2).replace(/\.?0+$/,"")+"%";
  // One price tool shared by the notice page and the finder. g: {low, mid, high} in percent of the basis.
  function priceTool(g,basis,{rough=false,unit=false,fromBudget=false,onUse=null}={}){
    const box=el("div",null,"price-tool"),big=el("p",null,"big-price"),range=el("p"),bar=el("div",null,"price-bar"),band=el("i",null,"band"),mid=el("i",null,"mid"),mine=el("i",null,"mine"),
      baseInput=el("input"),myInput=el("input"),out=el("p",null,"verdict");
    // Room on both sides so a price outside the past range is still visible on the bar.
    const pad=Math.max((g.high-g.low)*.35,1),from=g.low-pad,to=g.high+pad,at=(v)=>Math.max(0,Math.min(100,(v-from)/(to-from)*100))+"%";
    band.style.left=at(g.low);band.style.width=`calc(${at(g.high)} - ${at(g.low)})`;mid.style.left=at(g.mid);mine.hidden=true;bar.append(band,mid,mine);
    const digits=(i)=>Number(i.value.replace(/[^0-9]/g,""))||0,comma=(i)=>{const v=digits(i);i.value=v?v.toLocaleString():"";};
    for(const i of [baseInput,myInput]){i.type="text";i.inputMode="numeric";i.autocomplete="off";}
    baseInput.value=basis?Math.round(basis).toLocaleString():"";baseInput.placeholder=unit?"예: 320,000":"예: 120,000,000";myInput.placeholder=unit?"예: 290,000":"예: 105,000,000";
    const use=onUse?el("button","투찰했어요 · 기록 남기기"):null;if(use){use.type="button";use.onclick=()=>onUse(digits(myInput)||null);}
    const update=()=>{
      const base=digits(baseInput),my=digits(myInput);
      if(base){big.textContent="약 "+shortWon(base*g.mid/100);range.textContent=`비슷한 과거 낙찰은 대부분 ${shortWon(base*g.low/100)} ~ ${shortWon(base*g.high/100)} 사이였습니다.`;}
      else{big.textContent=`${unit?"기준 단가":"기초금액"}의 약 ${pct(g.mid)}`;range.textContent=`비슷한 과거 낙찰은 대부분 ${pct(g.low)} ~ ${pct(g.high)} 사이였습니다. 아래에 ${unit?"공고에 나온 기준 단가":"기초금액"}를 넣으면 금액으로 바꿔드립니다.`.replace("기초금액를","기초금액을");}
      myInput.disabled=!base;mine.hidden=!(base&&my);out.className="verdict";
      if(!base||!my){out.textContent="";return;}
      const rate=my/base*100;mine.style.left=at(rate);
      const [text,cls]=rate<g.low?["과거 낙찰보다 낮습니다. 하한율 아래로 내려가 탈락하거나, 이겨도 손해일 수 있습니다."," low"]:rate>g.high?["과거 낙찰보다 높습니다. 더 싸게 쓴 업체에 질 가능성이 큽니다."," high"]:rate<=g.mid?["과거 낙찰이 몰린 구간 안이고, 가운데보다 낮은 편입니다."," in"]:["과거 낙찰이 몰린 구간 안이지만, 가운데보다 높은 편입니다."," in"];
      out.className+=cls;out.textContent=`${unit?"기준 단가":"기초금액"}의 ${pct(rate)}입니다. ${text}`;
    };
    baseInput.oninput=()=>{comma(baseInput);update();};myInput.oninput=()=>{comma(myInput);update();};
    const l1=el("label",unit?"기준 단가 (원)":"기초금액 (부가세 포함, 원)"),l2=el("label","내가 쓰려는 금액 (원)");l1.append(baseInput);l2.append(myInput);
    box.append(big,range,bar);
    if(rough)box.append(el("p","이 공고는 예산 자료가 불분명해 금액이 5% 넘게 다를 수 있습니다. 기초금액을 꼭 확인해 넣으세요.","notice warning"));
    box.append(l1,el("small",unit?"공고문이나 물품내역서에 나온 1개(1벌·1kg) 기준 가격입니다.":fromBudget?"지금은 공고의 예산으로 채워두었습니다. 나라장터에 뜬 기초금액으로 바꾸면 더 정확해집니다.":"공고문이나 나라장터에 나온 금액입니다."),l2,out);if(use)box.append(use);
    update();return box;
  }
  // Recommended price from replaying past tenders. w: {kind, ratio, win, min_rate, start, step, curve, options}
  function winTool(w,basis,{rough=false,unit=false,fromBudget=false,onUse=null}={}){
    const box=el("div",null,"price-tool"),big=el("p",null,"big-price"),chance=el("p",null,"win-chance"),lines=el("div"),baseInput=el("input"),myInput=el("input"),out=el("p",null,"verdict");
    const digits=(i)=>Number(i.value.replace(/[^0-9]/g,""))||0,comma=(i)=>{const v=digits(i);i.value=v?v.toLocaleString():"";},up=(v)=>unit?Math.ceil(v):Math.ceil(v/10)*10;
    const shareAt=(ratio)=>{const pos=(ratio-w.start)/w.step,i=Math.floor(pos);if(pos<0)return w.kind==="floor"?0:w.curve[0];if(i>=w.curve.length-1)return ratio>1.001?0:w.curve[w.curve.length-1];return w.curve[i]+(w.curve[i+1]-w.curve[i])*(pos-i);};
    for(const i of [baseInput,myInput]){i.type="text";i.inputMode="numeric";i.autocomplete="off";}
    baseInput.value=basis?Math.round(basis).toLocaleString():"";baseInput.placeholder=unit?"예: 320,000":"예: 120,000,000";myInput.placeholder=unit?"예: 290,000":"예: 105,000,000";
    chance.textContent=`비슷한 과거 입찰에 이 가격을 넣었다면 ${inHundred(w.win)} 이겼습니다.`;
    const update=()=>{
      const base=digits(baseInput),my=digits(myInput),name=unit?"기준 단가":"기초금액";
      big.textContent=base?money(up(base*w.ratio)):`${name}의 ${pct(w.ratio*100)}`;clear(lines);
      if(w.min_rate)lines.append(el("p",base?`하한선은 약 ${money(Math.round(base*w.min_rate/100))}(${pct(w.min_rate)})입니다. 이보다 낮게 쓰면 탈락합니다.`:`이 공고의 하한선은 ${pct(w.min_rate)}입니다. 이보다 낮게 쓰면 탈락합니다.`));
      else if(w.options){const say=(r)=>base?money(up(base*r)):pct(r*100);lines.append(el("p",`더 확실하게 이기려면 ${say(w.options[0][0])} (${inHundred(w.options[0][1])})`),el("p",`이익을 더 남기려면 ${say(w.options[1][0])} (${inHundred(w.options[1][1])})`));}
      if(!base)lines.append(el("p",`아래에 ${unit?"공고에 나온 기준 단가를":"기초금액을"} 넣으면 금액으로 바꿔드립니다.`,"muted"));
      myInput.disabled=!base;out.className="verdict";
      if(!base||!my){out.textContent="";return;}
      const ratio=my/base,s=shareAt(ratio),below=w.min_rate&&ratio<w.min_rate/100;
      out.className+=below||s<w.win*.6?" low":" in";
      out.textContent=below?"하한선보다 낮아 탈락할 가능성이 큽니다.":ratio>1.001?`${name}보다 높아 이기기 어렵습니다.`:`${name}의 ${pct(ratio*100)}입니다. 이 가격이면 과거 비슷한 입찰 ${inHundred(s)} 이겼습니다.`;
    };
    baseInput.oninput=()=>{comma(baseInput);update();};myInput.oninput=()=>{comma(myInput);update();};
    const l1=el("label",unit?"기준 단가 (원)":"기초금액 (부가세 포함, 원)"),l2=el("label","다른 금액으로 바꿔 보기 (원)");l1.append(baseInput);l2.append(myInput);
    box.append(big,chance,lines);
    if(rough)box.append(el("p","이 공고는 예산 자료가 불분명해 금액이 5% 넘게 다를 수 있습니다. 기초금액을 꼭 확인해 넣으세요.","notice warning"));
    box.append(l1,el("small",unit?"공고문이나 물품내역서에 나온 1개(1벌·1kg) 기준 가격입니다.":fromBudget?"지금은 공고의 예산으로 채워두었습니다. 투찰 전에 나라장터에 뜬 기초금액으로 꼭 바꾸세요.":"공고문이나 나라장터에 나온 금액입니다."),l2,out);
    if(onUse){const use=el("button","투찰했어요 · 기록 남기기");use.type="button";use.onclick=()=>onUse(digits(myInput)||null);box.append(use);}
    update();return box;
  }
  function renderBidGuide(root,row,d,m){
    const g=row.guide,section=el("section",null,"bid-guide");root.append(section);
    section.append(el("h3",d.win_detail?"추천 투찰가":m.price?"참고 투찰금액":"가격 참고"),el("p",m.text,"method"));
    const record=el("button","투찰 기록 남기기");record.type="button";record.onclick=()=>chooseFeedback(row.id);
    if(!g){
      section.append(el("p","비교할 만한 과거 낙찰이 아직 부족해서 금액을 보여드리지 않습니다.","notice"));
      const go=el("button","비슷한 품목으로 직접 찾아보기");go.type="button";go.onclick=()=>switchTab("finder");
      const line=el("div",null,"actions");line.append(go,record);section.append(line);return;
    }
    if(g.unit_price)section.append(el("p","1개(1벌·1kg)당 단가로 투찰하는 공고일 가능성이 큽니다. 총액을 보여드리면 틀리기 쉬워 비율로 알려드립니다.","notice warning"));
    const w=d.win_detail;
    section.append((w?winTool:priceTool)(w||g,g.basis,{rough:!g.unit_price&&g.basis_kind==="estimate",unit:!!g.unit_price,fromBudget:!!g.basis,onUse:(amount)=>chooseFeedback(row.id,null,amount)}));
    section.append(el("p",w?"참가자격이 되고 심사(신용등급·납품실적 등)를 통과한다는 전제의 과거 성적입니다. 낙찰을 약속하는 금액은 아닙니다.":"과거 낙찰이 몰린 가격을 보여드리는 것이고, 이 금액이면 낙찰된다는 뜻은 아닙니다.","muted"));
    const why=fold(section,"이 금액은 어떻게 나왔나요?"),r=d.reference_range,ml=snapshot?.ml_reference,test=r&&snapshot?.reference_backtest?.by_tier?.[r.tier];
    if(w){
      const rep=snapshot?.win_model?.[w.kind];
      why.append(el("p",`과거 입찰마다 이긴 금액${w.min_rate?"과 하한선":""}을 놓고, 이 가격을 넣었다면 이겼을지 한 건씩 되돌려 봤습니다. 같은 방식의 과거 입찰은 ${w.count.toLocaleString()}건입니다.`));
      if(rep)why.append(el("p",`믿을 만한지 시험: 예전 자료로 정한 추천가를 그 뒤에 나온 입찰 ${rep.tested.toLocaleString()}건에 넣어 보니 ${pct(rep.win_share*100)}를 이겼습니다.${rep.chance_share?` 같은 입찰을 운으로 이길 비율은 ${pct(rep.chance_share*100)}입니다.`:""}`));
      why.append(el("p","자료가 매일 쌓이면서 추천가도 매일 다시 계산됩니다.","muted"));
      if(!g.mid)return;
      why.append(el("h3","과거 낙찰 가격대"));
    }
    const hit=g.by==="ml"?ml?.ml_hit_rate:test?.hit_rate;
    why.append(el("p",g.by==="ml"?`전국 과거 낙찰 ${(d.ml_range?.rows||0).toLocaleString()}건을 학습한 모델이 기관·품목·낙찰방식·금액을 보고 낸 값입니다.`:`${snapshot?.reference_tiers?.[r?.tier]||"비슷한 조건"}의 과거 낙찰 ${r?.count||0}건에서 나온 값입니다.`));
    if(hit)why.append(el("p",`이미 결과가 나온 입찰로 시험해 보니 10건 중 약 ${(hit*10).toFixed(1).replace(/\.0$/,"")}건이 이 범위 안에서 낙찰됐습니다.`));
    why.append(el("p",`낙찰률(예정가격 대비 낙찰금액)로는 ${pct(g.low)} ~ ${pct(g.high)}, 가운데 ${pct(g.mid)}입니다. 예정가격은 개찰 때 정해져서 실제와 몇 % 차이 날 수 있습니다.`));
    if(g.by==="ml"&&r)why.append(el("p",`비교용 단순 통계: ${snapshot?.reference_tiers?.[r.tier]||r.tier} ${r.count}건, ${pct(r.low)} ~ ${pct(r.high)}, 가운데 ${pct(r.median)}.`,"muted"));
    if(d.bid_range)why.append(el("p",`떨어진 업체까지 포함한 투찰 ${d.bid_range.count}건은 ${pct(d.bid_range.low)} ~ ${pct(d.bid_range.high)}, 가운데 ${pct(d.bid_range.median)}였습니다.`,"muted"));
    if(!g.unit_price)why.append(el("p","총액이 아니라 단가로 투찰하는 공고가 드물게 섞여 있습니다. 공고문에서 확인하세요.","muted"));
  }
  let finderQuery={q:"",inst:"",amount:""};
  async function renderFinder(){
    const root=clear($("#finder"));
    root.append(el("p","공고가 아직 없어도, 품목 이름만 넣으면 과거에 얼마쯤에 낙찰됐는지 보여드립니다.","muted"));
    const form=el("div",null,"data-card intake-form"),q=el("input"),inst=el("input"),amount=el("input");
    q.placeholder="품목명 (예: 전력량계, 노트북 등)";inst.placeholder="기관명 (선택, 예: 한국전력)";amount.placeholder="예: 120,000,000";amount.oninput=()=>{const v=Number(amount.value.replace(/[^0-9]/g,""));amount.value=v?v.toLocaleString():"";};amount.type="text";amount.inputMode="numeric";
    q.value=finderQuery.q;inst.value=finderQuery.inst;amount.value=finderQuery.amount;
    for(const [label,input] of [["품목명",q],["기관 (선택)",inst],["기초금액 또는 예산, 부가세 포함 (선택)",amount]]){const l=el("label",label);l.append(input);form.append(l);}
    const go=el("button","찾기","primary"),result=el("div");form.append(go);root.append(form,result);
    const run=async()=>{
      finderQuery={q:q.value,inst:inst.value,amount:amount.value};
      clear(result);const words=q.value.normalize("NFKC").toLowerCase().split(/\s+/).filter(Boolean);
      if(!words.length){result.append(el("p","품목명을 한 단어 이상 입력하세요.","muted"));return;}
      const wait=el("p","과거 낙찰자료 불러오는 중…","muted");result.append(wait);
      try{await loadHistory();}catch(e){wait.textContent=e.message;return;}
      wait.remove();
      const instWords=inst.value.normalize("NFKC").toLowerCase().split(/\s+/).filter(Boolean);
      const rows=(snapshot.history_index||[]).filter(r=>{const t=String(r.title||"").normalize("NFKC").toLowerCase(),i=String(r.institution||"").normalize("NFKC").toLowerCase();return words.every(w=>t.includes(w))&&instWords.every(w=>i.includes(w))&&rateOf(r)!=null;});
      if(!rows.length){result.append(el("p","맞는 과거 낙찰이 없습니다. 더 짧은 품목명으로 다시 찾아보세요. 계량기처럼 나라장터에서 경쟁입찰로 거의 사지 않는 품목은 자료가 없을 수 있습니다.","notice"));renderKepcoReference(result,{institution:"한국전력공사",title:words.join(" ")});return;}
      const base=Number(amount.value.replace(/[^0-9]/g,""))||0,groups=new Map(),few=[];
      for(const r of rows){const k=String(r.award_method||"낙찰방식 미확인").split("-")[0];if(!groups.has(k))groups.set(k,[]);groups.get(k).push(r);}
      result.append(el("p",`과거 낙찰 ${rows.length}건을 찾았습니다. 낙찰자를 정하는 방식에 따라 나눠 보여드립니다.`));
      const competes=(k)=>methodOf({award_method:k}).price?1:0;
      for(const [method,list] of [...groups].sort((a,b)=>competes(b[0])-competes(a[0])||b[1].length-a[1].length)){
        const box=el("div",null,"data-card"),rates=list.map(rateOf),m=methodOf({award_method:method});
        box.append(el("strong",`${method} · ${list.length}건`));
        if(m.short)box.append(el("p",m.text,"method"));
        if(list.length>=10){const g=rangeOf(rates);box.append(priceTool({low:g.low,mid:g.median,high:g.high},base));}
        const detail=el("details");detail.append(el("summary","최근 사례 보기"));
        for(const r of [...list].sort((a,b)=>String(b.awarded_at||"").localeCompare(String(a.awarded_at||""))).slice(0,8))detail.append(el("p",`${String(r.awarded_at||"").slice(0,10)} · ${r.title||"공고명 미확인"} · ${r.institution||"기관 미확인"} · 낙찰률 ${pct(rateOf(r))}${r.participant_count?` · 참가 ${r.participant_count}곳`:""}`));
        box.append(detail);if(list.length>=10)result.append(box);else few.push(box);
      }
      if(few.length){const d=fold(result,`건수가 적어 금액을 내지 않은 방식 ${few.length}개`);d.append(...few);if(few.length===groups.size)d.open=true;}
      result.append(el("small","제목에 단어가 들어간 공고를 모은 것이라 규격이 다른 물품이 섞일 수 있습니다. 낙찰을 보장하는 금액은 아닙니다."));
    };
    go.onclick=run;for(const i of [q,inst,amount])i.onkeydown=(e)=>{if(e.key==="Enter")run();};
    if(finderQuery.q)run();
  }
  function renderSpecification(root,d) {
    const box=el("details",null,"spec-fields");box.append(el("summary","비교할 제품·규격 확인"),el("p","투찰 전에도 모델을 등록할 수 있습니다. 같은 규격 식별값을 쓰면 과거 낙찰가와 더 정확하게 연결됩니다.","muted"));
    const inputs={};
    for(const [key,label,type] of [["product_key","동일 규격 식별값 (제조사/모델/주요 규격)","text"],["manufacturer_model","모델","text"],["quantity","수량","number"],["unit","단위","text"],["estimate_ex_vat","공고 추정가격 총액 (부가세 별도)","number"],["reviewer","확인한 사람","text"]]) {
      const wrap=el("label",label),input=el("input");input.type=type;input.value=d[key]||"";
      if(type==="number"){input.min="0";input.step="any";}else input.maxLength=300;
      inputs[key]=input;wrap.append(input);box.append(wrap);
    }
    const label=el("label"),verified=el("input");verified.type="checkbox";label.append(verified,document.createTextNode(" 원문에서 규격·수량·단위·총액·부가세 별도 기준을 대조했습니다"));box.append(label);
    const error=el("p"),button=el("button","확인한 규격 저장");button.onclick=()=>{try{
      const value={opportunity_id:d.id,revision:d.revision,verified:verified.checked};
      for(const [k,input]of Object.entries(inputs))value[k]=input.value;
      if(!value.reviewer||!value.product_key&&!value.manufacturer_model)throw new Error("모델 또는 규격 식별값과 확인한 사람을 입력하세요.");
      if(value.verified&&(!value.product_key||!value.unit||!(Number(value.quantity)>0)||!(Number(value.estimate_ex_vat)>0)))throw new Error("확정하려면 규격·수량·단위·추정가격을 모두 확인하세요.");
      prepareSave({version:1,specification:value},"품목 규격 확인");
    }catch(e){error.textContent=e.message;}};box.append(button,error);root.append(box);
  }
  function renderKepcoReference(root,d) {
    const k=snapshot?.kepco_reference;
    if(!k||!/한국전력/.test(d.institution||"")||!/AMIGO|전력량계/.test(d.title||""))return;
    const p=k.pattern||{};
    root.append(el("h3","한전 전력량계는 어떻게 사고 있나"));
    if(k.counterparties?.total)root.append(el("p",`최근 1년 확인한 계약 ${k.counterparties.total}건 중 ${k.counterparties.cooperative}건이 협동조합과 맺은 계약입니다. 더라온이 직접 참가할 수 있는지부터 공고문에서 확인하세요.`,"notice warning"));
    const settled=(p.reached_negotiated||0)+(p.not_reached||0);
    root.append(el("p",`${k.window[0]} ~ ${k.window[1]} 같은 규격·물량 묶음 ${p.lots}개 중 앞뒤가 잘린 ${p.edge_excluded}개를 뺀 ${settled}개를 봤습니다. ${p.reached_negotiated}개는 경쟁입찰이 거듭 유찰된 뒤 수의시담으로 넘어갔고, 나머지 ${p.not_reached}개는 경쟁 공고가 한 번뿐이었습니다. 유찰 이유와 참가자 수는 공개자료에 없습니다.`));
    const rounds=Object.entries(p.rounds_before_negotiated||{}).map(([n,c])=>`${n}회 ${c}건`).join(" · ");
    if(rounds)root.append(el("small",`수의로 넘어가기 전 경쟁입찰 횟수: ${rounds}`));
    for(const c of k.contracts||[])root.append(el("p",`${c.method}${c.kind==="unit_price"?"(대당 단가)":""} 계약률 확인 ${c.count}건: ${c.min===c.max?Number(c.min).toFixed(1)+"%":Number(c.min).toFixed(1)+"% ~ "+Number(c.max).toFixed(1)+"%"}${c.range_ready?"":" · 건수가 적어 범위로 쓰지 않습니다"}`));
    const cp=k.counterparties;
    if(cp&&cp.total)root.append(el("p",`확인한 계약 ${cp.total}건 중 ${cp.cooperative}건은 협동조합이 계약했고${cp.other_companies.length?`, 일반 회사(${cp.other_companies.join(", ")})와 맺은 계약도 ${cp.total-cp.cooperative}건 있습니다`:""}. 일반 회사가 계약할 수 있다는 근거는 되지만, 그 회사가 제조사인지는 확인하지 못했습니다.`));
    root.append(el("p",k.note,"notice"),el("p","참가자격(제조업·협동조합 등)은 공고문 원문으로 확인해야 하며 아직 검토 전입니다.","muted"));
  }
  function renderMarketDiscovery(root,d) {
    root.append(el("h3","국내·해외 시장가격"));
    const excluded=el("details"),excludedPrices=(d.market?.observations||[]).filter(p=>["sold_out","historical_display","starting_price"].includes(p.evidence_status));
    excluded.append(el("summary",`품절·과거가격·시작가격 ${excludedPrices.length}건 · 확정 매입가에서 제외`));
    for(const p of d.market?.observations||[]) {
      const box=el("div",null,"market-observation");
      let amount=`${p.unit_price} ${p.currency}`;try{amount=new Intl.NumberFormat("ko-KR",{style:"currency",currency:p.currency,maximumFractionDigits:p.currency==="KRW"?0:2}).format(Number(p.unit_price));}catch{}
      box.append(el("strong",`${amount} · ${p.model||p.title||"모델 미확인"}`),el("small",`${p.display_price_verified?"판매페이지 가격 대조함":"자동 수집 표시가·대조 전"} · ${p.country||"판매지역 미확인"} · ${p.supplier||"판매처 원문 확인"}`),el("small",`부가세 ${p.vat_basis==="included"?"포함":p.vat_basis==="excluded"?"별도":"미확인"} · 확인 ${date(p.checked_at)}`));
      if(p.conditions)box.append(el("p",p.conditions));
      else box.append(el("small",p.price_type||"공개 표시가격·조건 미확인"));
      box.append(link(p.source,"판매 페이지"));
      if(excludedPrices.includes(p))excluded.append(box);else root.append(box);
    }
    if(excludedPrices.length)root.append(excluded);
    if(d.market?.recurring_excluded_count)root.append(el("p",`렌탈·할부 표시액 ${d.market.recurring_excluded_count}건은 전액 매입가 비교에서 제외했습니다.`,"notice"));
    if(!(d.market?.observations||[]).length)root.append(el("p","비교할 구매가격은 아직 확인 전입니다. 아래 후보 원문을 대조하거나 견적을 받아주세요.","muted"));
    for(const run of d.market_search||[])if(run.identification?.note){root.append(el("p",run.identification.note,"notice"));if(run.specification_source)root.append(link(run.specification_source,"대조한 구매 규격서"));}
    for(const run of d.market_search||[])for(const region of run.results||[]) {
      const group=el("details");group.append(el("summary",`${region.region} 검색 후보 ${(region.sources||[]).length}곳`));
      for(const source of region.sources||[]){const p=el("p");p.append(link(source.url,source.title||"검색 출처"),el("small",source.price_status||"가격·규격 확인 필요"));group.append(p);}root.append(group);
    }
    const details=el("details");details.append(el("summary","국내·해외 가격 찾기와 상품 주소 등록"),el("p","검색 바로가기는 검색 결과 자동수집이 아닙니다. 찾은 공개 상품 주소는 등록 후 갱신하며, 수집 제한·가격 미표시는 미확인으로 표시합니다.","muted"));
    const term=d.manufacturer_model||String(d.title||"").replace(/^\[[^\]]+\]/,"");
    for(const [name,base,key,q] of [["네이버 국내","https://search.naver.com/search.naver","query",term+" 가격"],["Google 국내·해외","https://www.google.com/search","q",term+" price"],["중국 공급처","https://www.google.com/search","q",term+" China manufacturer wholesale price"],["대만 공급처","https://www.google.com/search","q",term+" Taiwan manufacturer price"],["미국 공급처","https://www.google.com/search","q",term+" USA distributor price"]]){const p=el("p"),u=new URL(base);u.searchParams.set(key,q);p.append(link(u.href,name));details.append(p);}
    const input=el("input");input.type="url";input.placeholder="확인한 공개 상품 페이지 https://…";input.setAttribute("aria-label","시장가격 상품 주소");
    const b=el("button","이 상품 주소를 비교자료로 등록");b.onclick=()=>{try{const u=new URL(input.value);if(u.protocol!=="https:"||u.username||u.password||u.hash)throw new Error("공개 HTTPS 상품 주소를 입력하세요.");prepareSave({version:1,market:{opportunity_id:d.id,source_url:u.href}},"시장가격 자료");}catch(e){alert(e.message);}};
    details.append(input,b);root.append(details);
  }

  // Download only public ciphertext while the user enters their password.
  encryptedSnapshot().catch(() => {});
})();

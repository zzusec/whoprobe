/* Read-only page evidence. No network requests or persistent IDs. */
(() => {
  "use strict";
  const unknown = "未测";
  const flag = v => v === true ? "是" : v === false ? "否" : unknown;
  const ms = v => Number.isFinite(v) && v >= 0 ? `${+v.toFixed(1)} ms` : unknown;
  const safe = fn => { try { return fn(); } catch (_) { return undefined; } };
  const mq = q => safe(() => matchMedia(q).matches);
  const dur = (a, b) => a > 0 && b > a ? ms(b - a) : unknown;
  const groups = {
    request: "导航、后续请求与脚本对照",
    context: "窗口、权限策略与交互资格",
    nav: "原导航与页面生命周期",
    quality: "加载体验与资源开销",
    run: "本轮测量条件与时延分布",
    display: "视口、输入设备与区域",
    media: "图形、播放与编解码",
    storage: "本站存储空间",
    privacy: "数据接收范围"
  };
  const lists = {}, cells = new Map();
  let ui, first, run, link = 0;
  function put(group, label, value) {
    if (!ui) return;
    const key = group + ":" + label;
    if (!cells.has(key)) {
      ui.row(lists[group], label, "", ["request", "display", "storage"].includes(group));
      cells.set(key, lists[group].lastElementChild.lastElementChild);
    }
    const cell = cells.get(key), text = String(value ?? unknown);
    if (cell.textContent !== text) cell.textContent = text;
  }

  function headers(next, hints) {
    if (!ui) return;
    const get = (obj, k) => obj === false ? "请求未测出" : !obj ? "待测" : !Object.hasOwn(obj, k) ? "未收到" : obj[k] ?? "未回显";
    if (next) { run.me = true; put("run","本站 /me","已收到响应"); }
    hints ??= run?.hints;
    if (run) run.hints = hints;
    const data = safe(() => navigator.userAgentData);
    const signals = [
      ["语言", "accept-language", safe(() => navigator.languages?.join(", "))],
      ["浏览器品牌", "sec-ch-ua", data?.brands?.map(x => x.brand + " " + x.version).join(", ")],
      ["移动标志", "sec-ch-ua-mobile", data?.mobile],
      ["设备形态", "sec-ch-ua-form-factors", hints?.formFactors?.join(", ")],
      ["平台", "sec-ch-ua-platform", data?.platform],
      ["来源（仅 origin）", "referer", safe(() => new URL(document.referrer).origin)],
      ["GPC", "sec-gpc", safe(() => navigator.globalPrivacyControl)],
      ["DNT（旧信号）", "dnt", safe(() => navigator.doNotTrack)],
      ["省流", "save-data", safe(() => navigator.connection?.saveData)]
    ];
    put("request", "顺序", "原导航 → 本轮 /me → 脚本。提示可在首页响应后才启用；缺失不等于关闭。");
    for (const [title, key, js] of signals) {
      put("request", title, [get(first, key), get(next, key), js === "" || js == null ? "未暴露" : js].join(" → "));
    }
    put("request", "导航上下文", ["sec-fetch-site","sec-fetch-dest","sec-purpose","priority"].map(k => k + ": " + get(first,k)).join(" · "));
    put("request", "压缩声明", get(first, "accept-encoding"));
    put("request", "CSS 省流", mediaChoice("prefers-reduced-data", ["reduce","no-preference"]));
  }

  function mediaChoice(feature, values) {
    return values.filter(v => mq(`(${feature}: ${v})`)).join(" / ") || "未匹配或不支持";
  }
  function context() {
    const show = (k,v) => put("context",k,v);
    show("安全上下文 / 跨源隔离 / 按源分组", [window.isSecureContext, window.crossOriginIsolated, window.originAgentCluster].map(flag).join(" / "));
    show("所在窗口", window.top === window ? "顶层文档" : "嵌入页");
    show("可全屏 / 当前元素全屏", flag(document.fullscreenEnabled) + " / " + flag(!!document.fullscreenElement));
    const policy = document.permissionsPolicy || document.featurePolicy;
    const known = safe(() => policy.features());
    const targets = ["geolocation","camera","microphone","bluetooth","usb","window-management","local-fonts","fullscreen","encrypted-media","display-capture","publickey-credentials-get"];
    const supported = targets.filter(k => known?.includes(k));
    const permitted = supported.filter(k => safe(() => policy.allowsFeature(k)) === true);
    const denied = supported.filter(k => safe(() => policy.allowsFeature(k)) === false);
    show("文档策略允许", supported.length ? permitted.join("、") || "未见" : unknown);
    show("策略限制", supported.length ? denied.join("、") || "未见" : unknown);
    show("策略未确认", targets.filter(k => !permitted.includes(k) && !denied.includes(k)).join("、") || "无");
    show("解释", "策略可能来自本站或上层文档。允许不代表已经授权，拒绝也不一定是用户操作。");
  }

  function activation() {
    const a = navigator.userActivation;
    put("context", "最近操作前：当前 / 曾激活", flag(a?.isActive) + " / " + flag(a?.hasBeenActive));
  }
  function violations() {
    const counts = new Map();
    function record(key) {
      counts.set(key, (counts.get(key) || 0) + 1);
      put("context", "策略事件（含自测）", [...counts].map(([k,n]) => k + " × " + n).join(" · "));
    }
    document.addEventListener("securitypolicyviolation", e => record(e.disposition + " / " + e.effectiveDirective));
    safe(() => new ReportingObserver(reports => reports.forEach(r => record(r.type)),
      { types: ["permissions-policy-violation", "intervention"], buffered:true }).observe());
    put("context", "策略事件（含自测）", "未观测到事件");
  }

  function navigation() {
    const n = safe(() => performance.getEntriesByType("navigation")[0]);
    if (!n) return put("nav","导航计时","无记录");
    const timed = [
      ["重定向",n.redirectStart,n.redirectEnd], ["DNS",n.domainLookupStart,n.domainLookupEnd],
      ["建连（含 TLS）",n.connectStart,n.connectEnd], ["TLS",n.secureConnectionStart,n.connectEnd],
      ["请求到首字节",n.requestStart,n.responseStart], ["正文下载",n.responseStart,n.responseEnd]
    ];
    for (const [key, a, b] of timed) put("nav",key,dur(a,b));
    put("nav", "从导航开始：DOM 就绪 / 加载完成", [n.domContentLoadedEventEnd,n.loadEventEnd].map(v=> v>0 ? ms(v) : unknown).join(" / "));
    put("nav", "计时范围", "复用、缓存、精度限制或尚未完成可能没有时长。TLS 包含在建连内。");
    put("nav", "类型 / 交付 / SW 参与线索", [n.type, n.deliveryType || "未声明", n.workerStart > 0 ? "有" : "未见"].join(" · "));
    put("nav", "当前 SW 控制", flag(safe(() => !!navigator.serviceWorker.controller)) + "（不证明原导航由其处理）");
    put("nav", "预渲染", n.activationStart > 0 ? "激活于 " + ms(n.activationStart) : flag(document.prerendering));
    put("nav", "丢弃后重载", flag(document.wasDiscarded));
    put("nav", "未恢复原因（仅本页）", n.notRestoredReasons?.reasons?.map(x=>x.reason).join("、") || "未报告");
    const timing = ui.lab?.navigation(ui.nav.connection);
    if (timing?.body) {
      const { encodedBytes: a, decodedBytes: b } = timing.body;
      put("nav","正文节省",`${b-a} B · ${((1-a/b)*100).toFixed(1)}%`);
    }
    const metrics = new Map((n.serverTiming || []).map(m => [m.name,m.duration]));
    put("nav","应用准备 / 编码 / 缓存策略", [ms(metrics.get("wp_prepare")), metrics.has("wp_gzip") ? "gzip" : metrics.has("wp_identity") ? "identity" : unknown, metrics.has("wp_no_store") ? "no-store" : unknown].join(" · "));
    put("nav","解释","应用耗时不含响应压缩；边缘可能改写编码。等待时间减应用耗时不等于网络 RTT。");
  }

  function observe(type, callback, options = {}) {
    if (!window.PerformanceObserver?.supportedEntryTypes?.includes(type)) return false;
    return !!safe(() => {
      const observer = new PerformanceObserver(list => list.getEntries().forEach(callback));
      observer.observe({type, buffered:true, ...options});
      return observer;
    });
  }

  function experience() {
    const show = (k,v) => put("quality",k,v);
    show("采样范围","本次文档的原始读数，非网站总体指标。后台、预渲染和恢复会影响结果。");
    const watch = (type, k, onEntry, opts) => show(k, observe(type, onEntry, opts) ? "暂无样本" : "不支持");
    watch("paint","首次内容 FCP",e => {
      if (e.name === "first-contentful-paint") show("首次内容 FCP",ms(e.startTime));
    });
    watch("largest-contentful-paint","主要内容 LCP 候选", e => show("主要内容 LCP 候选",ms(e.startTime)));
    let cls = 0, value = 0, start = 0, last = -Infinity;
    watch("layout-shift","布局偏移 CLS", e => {
      if (e.hadRecentInput) return;
      if (e.startTime-last >= 1000 || e.startTime-start >= 5000) {
        start = e.startTime;
        value = 0;
      }
      last = e.startTime;
      value += e.value;
      cls = Math.max(cls,value);
      show("布局偏移 CLS",cls.toFixed(3));
    });
    // Event Timing groups related events under one interaction. Use p98 when
    // the UA provides the full denominator, including interactions below 16ms.
    const slowest = new Map();
    watch("event","交互响应", e => {
      if (!e.interactionId) return;
      const id = e.interactionId;
      slowest.set(id,Math.max(e.duration,slowest.get(id) || 0));
      const events = [...slowest].sort((a,b) => b[1]-a[1]);
      if (events.length > 200) slowest.delete(events.pop()[0]);
      const count = performance.interactionCount;
      const rank = Math.floor(count / 50);
      const label = Number.isInteger(count) && count > 0 && events[rank]
        ? "INP 参考值 " + ms(events[rank][1]) + " · " + count + " 次交互"
        : "已见最长 " + ms(events[0][1]) + "（样本不足以估算 INP）";
      show("交互响应",label);
    }, {durationThreshold:16});
    for (const [type,k] of [["longtask","长任务"],["long-animation-frame","长动画帧"]]) {
      let count = 0, max = 0, block = 0;
      watch(type,k,e => {
        const phase = run?.phases.find(p => e.startTime >= p.start && e.startTime < p.end);
        if (phase) {
          phase[type] = (phase[type] || 0) + 1;
          put("run",phase.label + " / " + k,phase[type] + " 次");
        } else if (run && !run.done && e.startTime >= run.t) {
          run.pending[type] = (run.pending[type] || 0) + 1;
        }
        max = Math.max(max,e.duration);
        block += e.blockingDuration ?? Math.max(0,e.duration-50);
        show(k,`${++count} 次 · 最长 ${ms(max)} · 阻塞 ${ms(block)}（分栏不相加）`);
      });
    }

    const resources = new Map(), external = new Set();
    observe("resource",e => {
      const type = e.initiatorType || "其他";
      const r = resources.get(type) || { count:0, failures:0, missing:0, bytes:0 };
      r.count++;
      if (e.responseStatus >= 400) r.failures++;
      if (e.transferSize > 0) r.bytes += e.transferSize;
      else r.missing++;
      resources.set(type,r);
      show("资源 / " + type, `${r.count} 次 · 已知 HTTP 错误 ${r.failures} · 可见 ${r.bytes} B · 零或隐藏 ${r.missing} 次`);
      const url = safe(() => new URL(e.name));
      if (url?.protocol === "https:" && url.origin !== location.origin) {
        // Never retain arbitrary hosts, dynamic labels, query strings or resource paths.
        const known = ["ip.sb","ipwho.is","icanhazip.com","ipip.net","iqiyi.com","chatgpt.com","claude.ai","cloudflare.com","amazonaws.com","google.com","googlesyndication.com","doubleclick.net","google-analytics.com","facebook.net","baidu.com","tiktok.com","bing.com","hotjar.com"];
        external.add(known.find(k => url.hostname === k || url.hostname.endsWith("." + k)) || "其他跨源");
        put("privacy","本页跨源资源记录", [...external].join("、"));
      }
    });
  }

  function networkEvent() {
    link++;
    put("run","系统报告在线 / 网络状态事件",flag(navigator.onLine) + " / " + link + " 次（含估值变化，非切网证明）");
  }

  function latency(label) {
    if (!ui || !run) return () => {};
    const current = run, sets = new Map();
    return value => {
      if (run !== current) return;
      const index = link - current.link;
      const group = sets.get(index) || {values:[],missed:0};
      sets.set(index,group);
      const a = group.values;
      if (Number.isFinite(value) && value >= 0) a.push(value);
      else group.missed++;
      a.sort((x,y) => x-y);
      const mid = (a[Math.floor((a.length-1)/2)] + a[Math.floor(a.length/2)]) / 2;
      put("run", label + " · 网络段 " + (index+1), `${a.length} 个有效 · 失败或未测 ${group.missed} · 中位 ${ms(mid)} · 极差 ${ms(a.at(-1)-a[0])}`);
    };
  }

  function phase(label, end) {
    if (!ui || !run) return;
    const name = "wp:" + label;
    const now = performance.now();
    let elapsed = now - run.t;
    safe(() => {
      performance.mark("wp:end");
      elapsed = performance.measure(name,"wp:begin","wp:end").duration;
      performance.clearMeasures(name);
      performance.clearMarks("wp:end");
      performance.clearMarks("wp:begin");
      if (!end) performance.mark("wp:begin");
    });
    run.phases.push({label,start:run.t,end:now,...run.pending});
    for (const [type,n] of Object.entries(run.pending)) {
      put("run", label + " / " + (type === "longtask" ? "长任务" : "长动画帧"), n + " 次");
    }
    run.pending = {};
    run.t = now;
    put("run","阶段 / " + label,ms(elapsed));
    if (end) {
      run.done = true;
      if (!run.me) headers(false,null);
    }
  }

  function start() {
    if (!ui) return;
    lists.run.replaceChildren();
    for (const k of cells.keys()) if (k.startsWith("run:")) cells.delete(k);
    run = { t: performance.now(), link, phases:[], pending:{} };
    safe(() => performance.mark("wp:begin"));
    headers(null,null);
    put("run","本站 /me","未取得响应");
    put("run","采样开始",new Date().toLocaleTimeString());
    put("run","后台或冻结",flag(document.hidden));
    put("run","本机在线提示", flag(navigator.onLine) + "（不保证互联网可达）");
    put("run","测量口径","HTTP 是常规 ping 完整请求，WS 是控制帧。网络估值或在线状态变化时另分段。失败不代表丢包。");
    ui.byId("clientCoverage").textContent = "正在采集本轮读数…";
  }
  function coverage(status,total) {
    if (!ui) return;
    const count = label => Object.values(status || {}).filter(x => x === label).length;
    ui.byId("clientCoverage").textContent = `目录 ${total} 项 · 常规返回 ${count("已返回")} · 标注未测 ${count("未测")} · 待手动 ${count("待手动")} · 未返回 ${total-Object.keys(status || {}).length}。返回结果可能只含部分字段。`;
  }

  function lifecycle() {
    const refresh = () => { navigation(); context(); };
    refresh();
    window.addEventListener("load", () => setTimeout(refresh,0), {once:true});
    window.addEventListener("pageshow",e => {
      put("nav","前进后退缓存", e.persisted ? "已恢复；收据为原导航，可能已过期" : "本次未从 BFCache 恢复");
      refresh();
    });
    for (const event of ["visibilitychange","freeze","resume"]) {
      document.addEventListener(event, () => {
        if (run && !run.done && (document.hidden || event === "freeze")) put("run","后台或冻结","是，采样可能受限");
      });
    }
    window.addEventListener("online",networkEvent);
    window.addEventListener("offline",networkEvent);
    safe(() => navigator.connection?.addEventListener("change",networkEvent));
    document.addEventListener("fullscreenchange",context);
    document.addEventListener("click",activation,true);
    activation();
  }

  function display() {
    const show = (k,v) => put("display",k,v);
    const inset = ui.node("div",null,"wp-inset");
    const units = ["svh","lvh","dvh"].map(unit => {
      const el = ui.node("div");
      if (safe(() => CSS.supports("height","100"+unit))) el.style.height = "100"+unit;
      inset.append(el);
      return el;
    });
    document.body.append(inset);
    function resize() {
      const vv = window.visualViewport;
      show("布局 / 可视视口", `${innerWidth} × ${innerHeight} / ` + (vv ? `${Math.round(vv.width)} × ${Math.round(vv.height)} · 缩放 ${+vv.scale.toFixed(2)}` : unknown));
      show("安全边距（上右下左）", getComputedStyle(inset).padding + "（受页面设置影响）");
      show("小 / 大 / 动态视口高度",units.map(el => el.style.height ? el.offsetHeight+"px" : unknown).join(" / "));
      show("屏幕 / 内容方向", (screen.orientation?.type || unknown) + " / " + mediaChoice("orientation",["portrait","landscape"]));
      show("水平 / 垂直分段",["horizontal","vertical"].map(k=>mediaChoice(k+"-viewport-segments",[1,2,3])).join(" · "));
      show("折叠姿态",navigator.devicePosture?.type);
      show("主指针 / 可用指针",["pointer","any-pointer"].map(k=>mediaChoice(k,["fine","coarse","none"])).join(" · "));
      show("悬停 / 任意悬停",["hover","any-hover"].map(k=>mediaChoice(k,["hover","none"])).join(" · "));
    }
    resize();
    let queued = false;
    const update = () => {
      if (!queued) requestAnimationFrame(() => { queued=false; resize(); });
      queued=true;
    };
    window.addEventListener("resize",update);
    for (const [obj,key] of [[window.visualViewport,"resize"],[screen.orientation,"change"],[navigator.devicePosture,"change"],
      ...["(any-pointer:fine)","(any-pointer:coarse)","(any-hover:hover)","(pointer:fine)"].map(q=>[safe(()=>matchMedia(q)),"change"])]) {
      obj?.addEventListener?.(key,update);
    }
    function language(event) {
      const loc = safe(() => new Intl.Locale(navigator.language));
      const w = safe(() => loc.getWeekInfo?.() || loc.weekInfo);
      show("文字方向",safe(() => (loc.getTextInfo?.() || loc.textInfo).direction));
      show("区域周末 / 首周最少天数",w ? w.weekend.map(n=>"周"+"一二三四五六日"[n-1]).join("、")+" / "+w.minimalDays : unknown);
      show("本页语言变化",event ? "已变化，区域默认值不是实际居住地" : "尚未观察到");
    }
    language();
    window.addEventListener("languagechange", language);
  }

  async function storage() {
    const manager = navigator.storage;
    const data = await manager?.estimate?.().catch(() => null);
    if (Number.isFinite(data?.usage) && data.quota > 0) {
      const mb = data.usage/1048576;
      put("storage","已用分档 / 配额使用率", (mb < 1 ? "< 1 MiB" : mb < 10 ? "1–10 MiB" : mb < 100 ? "10–100 MiB" : "≥100 MiB")
        + " · 约 " + (100*data.usage/data.quota).toFixed(2)+"%（非磁盘容量）");
    } else put("storage","配额使用率",unknown);
    put("storage","已获持久化",flag(await manager?.persisted?.().catch(() => null)));
  }

  async function media() {
    const show = (k,v) => put("media",k,v);
    show("画中画策略",flag(document.pictureInPictureEnabled));
    show("视频动态范围",mediaChoice("video-dynamic-range",["high","standard"]));
    show("采集约束声明", safe(() => Object.entries(navigator.mediaDevices.getSupportedConstraints()).filter(([,v])=>v).map(([k])=>k).join("、")));
    for (const kind of ["audio","video"]) {
      show("RTC 接收 / " + kind, safe(() => [...new Set(RTCRtpReceiver.getCapabilities(kind).codecs.map(x=>x.mimeType))].join("、")));
    }
    const cv = () => document.createElement("canvas");
    show("Canvas 申请 P3 / 实际",safe(()=>cv().getContext("2d",{colorSpace:"display-p3"}).getContextAttributes().colorSpace));
    const canvas = cv();
    const gl = safe(()=>canvas.getContext("webgl2") || canvas.getContext("webgl"));
    show("WebGL 绘图色域",gl?.drawingBufferColorSpace);
    if (gl) {
      show("独立 WebGL 上下文","未观察到丢失（不含主动销毁的探针）");
      canvas.addEventListener("webglcontextlost",e=>{e.preventDefault();show("独立 WebGL 上下文","已丢失");});
      canvas.addEventListener("webglcontextrestored",()=>show("独立 WebGL 上下文","已恢复"));
      lists.media.append(canvas);
      canvas.hidden=true;
    }
    const configs = {
      VideoDecoder: { codec:"vp8",codedWidth:640,codedHeight:360 },
      VideoEncoder: { codec:"vp8",width:640,height:360,bitrate:500000,framerate:30 },
      AudioDecoder: { codec:"opus",sampleRate:48000,numberOfChannels:2 },
      AudioEncoder: { codec:"opus",sampleRate:48000,numberOfChannels:2,bitrate:96000 }
    };
    for (const [name, config] of Object.entries(configs)) {
      const type = window[name];
      const result = await safe(() => type?.isConfigSupported(config).catch(()=>null));
      show(name+" · "+config.codec,flag(result?.supported) + "（仅配置支持）");
    }
  }

  async function watchGPU(adapter) {
    if (!ui || !run) return;
    const current = run;
    const show = value => {
      if (current === run) put("run","WebGPU 设备",value);
    };
    if (!adapter?.requestDevice) return show("未获得适配器");
    let device;
    try {
      device = await adapter.requestDevice();
      if (current !== run || current.done) return show("未能在本轮取得读数");
      const loss = await Promise.race([device.lost,new Promise(resolve => setTimeout(resolve,3000))]);
      show(!loss ? "3 秒内未观察到丢失" : loss.reason === "destroyed" ? "已释放" : "观测到设备丢失（原因未确认）");
    } catch (_) { show("不可用或未能完成"); }
    finally { device?.destroy(); }
  }

  function mount(view) {
    ui = view;
    first = Object.fromEntries(ui.nav.request.headers.map(h=>[h.name.toLowerCase(),h.value]));
    for (const [name,title] of Object.entries(groups)) {
      const details = ui.node("details",null,"visibility-details");
      const list = lists[name] = ui.node("dl",null,"visibility-list");
      details.append(ui.node("summary",title),list);
      ui.byId("clientInsights").append(details);
    }
    put("privacy","本地", "交互只统计耗时；不记录资源地址、元素或输入内容。临时写入、授权和主动联测需点击。");
    put("privacy","浏览器直连", "分流、DNS、STUN、拦截和测距探针会访问外部服务，对方可见来源 IP。");
    put("privacy","本页跨源资源记录","未见记录；不涵盖所有网络活动，记录不证明请求成功。");
    put("privacy","后端可能查询", "IP 定位、信誉和路由服务（如 RIPE、SANS、Shodan）、DNS 查询可收到 IP、前缀或域名；缓存命中可能不外发。");
    put("privacy","可选来源配置", (ui.nav.settings.optionalServices || []).join("、") || "未启用");
    put("privacy","公开分享","单独提交脱敏摘要；访问记录配置见页脚。");
    for (const task of [lifecycle, experience, violations, display, storage, media, images]) {
      Promise.resolve(safe(task)).catch(()=>{});
    }
  }
  if (document.getElementById("whoNavigationReceipt")) window.WhoInsights = {mount,start,phase,headers,latency,coverage,watchGPU};

  // Solid 2×2 test images; no external requests.
  async function images() {
    const samples = {
      "webp": "UklGRjgAAABXRUJQVlA4ICwAAADQAQCdASoCAAIAAUAmJaACdLoB+AADsAD+8MQL/xDPR6mS7/52DYl2vAAAAA==",
      "avif": "AAAAIGZ0eXBhdmlmAAAAAGF2aWZtaWYxbWlhZk1BMUIAAADrbWV0YQAAAAAAAAAhaGRscgAAAAAAAAAAcGljdAAAAAAAAAAAAAAAAAAAAAAOcGl0bQAAAAAAAQAAAB5pbG9jAAAAAEQAAAEAAQAAAAEAAAETAAAAKQAAAChpaW5mAAAAAAABAAAAGmluZmUCAAAAAAEAAGF2MDFDb2xvcgAAAABqaXBycAAAAEtpcGNvAAAAFGlzcGUAAAAAAAAAAgAAAAIAAAAQcGl4aQAAAAADCAgIAAAADGF2MUOBAAwAAAAAE2NvbHJuY2x4AAEADQAGgAAAABdpcG1hAAAAAAAAAAEAAQQBAoMEAAAAMW1kYXQSAAoIGAA2iAhoNCAyGxTHh4ZlAgggnlAAAABIWtlc1jGRigpVDQWrmA==",
      "jxl": "/woIkAEAE4gCAMAAtZ8gAAAVKqOMG7yc6/nyQ4fFtI3rDG21bWEJY7O9MEhIOIKNi+bdnPUeJQckpJIE"
};
    for (const [format, bytes] of Object.entries(samples)) {
      const mime = "image/" + format;
      const declared = await safe(()=>window.ImageDecoder?.isTypeSupported(mime).catch(()=>null));
      const image = new Image();
      image.src = `data:${mime};base64,${bytes}`;
      const ok = await image.decode?.().then(()=>image.naturalWidth === 2,()=>false);
      put("media",format.toUpperCase() + " 声明 / 样图解码",flag(declared) + " / " + flag(ok));
    }
  }
})();

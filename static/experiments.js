/* One-shot experiments. No state is reused by the regular probes. */
"use strict";
window.WhoExperiments = ({node, byId, row}) => {
  const section = byId("clientTests");
  const flag = v => v == null ? "未暴露" : v ? "是" : "否";
  function test(id, title, label, note, task) {
    const pane = node("div", null, "visibility-test");
    const line = node("div", null, "visibility-test-title");
    const button = node("button", label, "visibility-button");
    const output = node("dl", null, "visibility-list");
    output.setAttribute("role","status");
    button.type = "button";
    button.id = id;
    line.append(node("h4",title), button);
    pane.append(line,node("p",note),output);
    section.append(pane);
    const report = rows => {
      output.replaceChildren();
      for (const [key,value] of rows) row(output,key,value);
    };
    if (task) button.onclick = async () => {
      button.disabled = true;
      report([["状态","测量中…"]]);
      try { report(await task()); }
      catch (err) { report([["未完成",err?.name || "未测出"]]); }
      finally { button.disabled = false; }
    };
    return {button,pane,report,output};
  }

  const asPromise = req => new Promise((resolve,reject) => {
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
    req.onblocked = () => reject(new Error("blocked"));
  });
  async function storage() {
    const key = "wp_once_" + Array.from(crypto.getRandomValues(new Uint32Array(4))).join("_");
    const url = new URL("./" + key,document.baseURI).href;
    const cookie = () => document.cookie.split(/;\s*/).find(c=>c.startsWith(key+"="))?.split("=")[1];
    const suffix = "; Path=/; SameSite=Strict" + (location.protocol === "https:" ? "; Secure" : "");
    const results = [];
    async function check(name, write, read, remove) {
      // Keep cleanup attached to the actual operation even if the UI times out.
      // A late completion must not overwrite the next run's report.
      const run = async () => {
        let state, cleaned = false;
        try {
          await write();
          state = await read() === "1" ? "写入并读回" : "未能读回";
        } catch (e) {
          state = "未测出：" + (e?.name || "不可用");
        } finally {
          try { cleaned = await remove(); } catch (_) {}
        }
        return state + (cleaned ? " · 已清理" : " · 清理未确认");
      };
      let timer;
      const timeout = new Promise(resolve => {
        timer = setTimeout(() => resolve("超时 · 清理未确认"), 2500);
      });
      try { results.push([name, await Promise.race([run(), timeout])]); }
      finally { clearTimeout(timer); }
    }
    await check("本站 Cookie",()=>{document.cookie=key+"=1; Max-Age=30"+suffix;},cookie,
      ()=>{document.cookie=key+"=; Max-Age=0"+suffix;return cookie() == null;});
    for (const name of ["sessionStorage","localStorage"]) {
      await check(name,()=>window[name].setItem(key,"1"),()=>window[name].getItem(key),
        ()=>{window[name].removeItem(key);return window[name].getItem(key)==null;});
    }
    let db;
    await check("IndexedDB",async()=>{
      const open = indexedDB.open(key,1);
      open.onupgradeneeded = () => open.result.createObjectStore("test");
      db = await asPromise(open);
      await asPromise(db.transaction("test","readwrite").objectStore("test").put("1",key));
    },()=>asPromise(db.transaction("test").objectStore("test").get(key)),
    async()=>{db?.close();await asPromise(indexedDB.deleteDatabase(key));return true;});
    let cache;
    await check("CacheStorage",async()=>{
      cache=await caches.open(key);
      await cache.put(url,new Response("1"));
    },async()=>(await cache.match(url))?.text(),async()=>{await caches.delete(key);return !await caches.has(key);});
    let manager;
    try { manager = navigator.storage; } catch (_) {}
    if (manager?.getDirectory) {
      let dir, file;
      await check("站点私有文件 OPFS",async()=>{
        dir=await manager.getDirectory();
        file=await dir.getFileHandle(key,{create:true});
        const stream=await file.createWritable();
        try {await stream.write("1");await stream.close();}
        catch (e) {await stream.abort().catch(()=>{});throw e;}
      },async()=>(await file.getFile()).text(),async()=>{await dir.removeEntry(key);return true;});
    } else results.push(["OPFS","不支持"]);
    return results;
  }
  test("wpStorage","本站存储写读与清理","测试存储","只用本轮专用临时项，逐项写入、回读和删除。Cookie 最长 30 秒，不验证 HTTP 携带。",storage);

  const pad = test("wpPointer","输入设备与键盘遮挡","在此点击或轻触","只显示指针类别。点击下方空白框查看键盘几何，不读取输入内容。");
  pad.button.onpointerdown = e => pad.report([["输入类型", e.pointerType || "未暴露"],["主指针",flag(e.isPrimary)]]);
  const input = node("input");
  input.placeholder = "轻触查看键盘遮挡";
  input.autocomplete = "off";
  input.setAttribute("aria-label",input.placeholder);
  pad.pane.insertBefore(input,pad.output);
  const vk = navigator.virtualKeyboard;
  const keyboard = () => {
    if (document.activeElement !== input) return;
    const h = vk?.boundingRect?.height;
    pad.report([["键盘覆盖高度",h > 0 ? Math.ceil(h/50)*50 + " px 以内" : "未报告遮挡（不代表无键盘）"]]);
  };
  input.onfocus = keyboard;
  input.onblur = () => { input.value = ""; };
  vk?.addEventListener("geometrychange",keyboard);

  const policy = () => {try {return navigator.getAutoplayPolicy?.("mediaelement") ?? "未暴露";} catch (_) {return "未暴露";}};
  const initial = policy();
  const playback = test("wpPlayback","静音样片与字幕","播放 3 秒","本站 320 × 180 WebM，约 39 KiB。只检测当前播放环境，样片无音轨。",async () => {
    const video = node("video");
    video.muted = video.playsInline = true;
    const now = policy();
    const AC = window.AudioContext || window.webkitAudioContext;
    let ac, audio = "未暴露";
    try { if (AC) ac = new AC(); } catch (_) {}
    const urls = [];
    let timer, stalls = 0, waiting, buffered = 0, frames = 0;
    const stopWaiting = () => {
      if (waiting != null) buffered += performance.now() - waiting;
      waiting = null;
    };
    try {
      for (const [lang,text] of [["zh","播放测试"],["en","Playback test"]]) {
        const track = node("track");
        track.kind = "subtitles";
        track.srclang = track.label = lang;
        track.src = URL.createObjectURL(new Blob(["WEBVTT\n\n00:00.000 --> 00:03.000\n"+text+"\n"],{type:"text/vtt"}));
        urls.push(track.src);
        video.append(track);
      }
      video.src = "./assets/sample.webm";
      playback.pane.insertBefore(video,playback.output);
      video.onwaiting = () => { if (video.currentTime && waiting == null) {stalls++;waiting=performance.now();} };
      video.onplaying = stopWaiting;
      function frame() {frames++;if (!video.ended) video.requestVideoFrameCallback(frame);}
      video.requestVideoFrameCallback?.(frame);
      await new Promise((resolve,reject) => {
        timer = setTimeout(()=>reject(new DOMException("timeout","TimeoutError")),9000);
        video.onended = resolve;
        video.onerror = () => reject(new DOMException("media","NotSupportedError"));
        video.play().catch(reject);
      });
      stopWaiting();
      const q = video.getVideoPlaybackQuality?.();
      audio = ac?.state ?? audio;
      return [["加载时 / 点击时播放策略",initial + " / " + now],["静音播放 / 音频上下文","已完成 / "+audio],
        ["总帧 / 丢帧",q?.totalVideoFrames ? `${q.totalVideoFrames} / ${q.droppedVideoFrames}（${(100*q.droppedVideoFrames/q.totalVideoFrames).toFixed(1)}%）` : "未暴露"],
        ["呈现回调 / 等待",`${frames || "未测"} · ${stalls} 次 / ${Math.round(buffered)} ms`],
        ["字幕语言与状态",Array.from(video.textTracks,t=>t.language+" "+t.mode).join("、") || "未暴露"]];
    } finally {
      clearTimeout(timer);
      video.pause();
      video.remove();
      urls.forEach(url=>URL.revokeObjectURL(url));
      ac?.close().catch(()=>{});
    }
  });

  async function sample(path,signal,headers={},body) {
    const response = await fetch("./api/who/"+path,{
      method:body ? "POST" : "GET", credentials:"omit",cache:"no-store",referrerPolicy:"no-referrer",
      redirect:"error",signal,headers:{"X-Who-Sample":"1",...headers},body
    });
    if (!response.ok) throw new Error("HTTP "+response.status);
    return response;
  }
  const hints = test("wpHints","响应式资源提示","打开尺寸对照页 ↗","新页将临时请求视口宽度与像素密度提示，结果页恢复本站默认提示。");
  hints.button.onclick = () => window.open("./size-check", "_blank", "noopener");

  let measuring;
  const speed = test("wpSpeed","本站小样本吞吐","开始测速","下载、上传各 256 KiB 合成数据，另有少量计时请求；最多 12 秒。仅代表本站路径，不等同宽带上限。请在常规测量结束后运行。");
  speed.button.onclick = async () => {
    if (measuring) {measuring.abort();return;}
    const controller = measuring = new AbortController();
    const timer = setTimeout(()=>controller.abort(),12000);
    const signal = controller.signal;
    speed.button.textContent = "停止";
    speed.report([["状态","测量中…"]]);
    const stop = () => controller.abort();
    window.addEventListener("pagehide",stop,{once:true});
    const ping = async () => {
      const start = performance.now();
      await (await sample("ping?seq=sample",signal)).json();
      const end = performance.now();
      return {start,end,elapsed:end-start};
    };
    const size = 256*1024;
    async function transfer(upload) {
      const data = upload ? new Uint8Array(size) : null;
      const start = performance.now();
      const response = await sample("visibility/transfer",signal,upload ? {"Content-Type":"application/octet-stream"} : {},data);
      const n = upload ? (await response.json()).bytes : (await response.arrayBuffer()).byteLength;
      const end = performance.now(), time = end-start;
      if (n !== size || time <= 0) return null;
      return {mbps:(size*8/time/1000).toFixed(1), start, end};
    }
    try {
      const idle = await ping();
      const results = [["空闲请求",idle.elapsed.toFixed(1)+" ms"]];
      for (const upload of [false,true]) {
        const [x,during] = await Promise.all([transfer(upload), ping()]);
        const overlapped = x && during.start < x.end && x.start < during.end;
        results.push([upload ? "上传" : "下载", x?.mbps ? `${x.mbps} Mbps · 并发请求 ${overlapped ? during.elapsed.toFixed(1)+" ms" : "无重叠样本"}` : "未测出"]);
      }
      speed.report(results);
    } catch (_) {speed.report([["状态",signal.aborted ? "已停止或超时" : "传输未完成"]]);}
    finally {
      controller.abort();
      clearTimeout(timer);
      window.removeEventListener("pagehide",stop);
      speed.button.textContent = "开始测速";
      measuring = null;
    }
  };
};

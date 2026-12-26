(() => {
  "use strict";
  const show = v => v == null ? "未暴露" : typeof v === "boolean" ? (v ? "是" : "否") : v;
  async function read(kind) {
    if (!isSecureContext) return "需要 HTTPS 或可信本机环境";
    if (kind === "screens") {
      if (!window.getScreenDetails) return "不支持多屏详情";
      const { screens, currentScreen: s } = await window.getScreenDetails();
      const scales = screens.map(x => x.devicePixelRatio);
      return `${screens.length} 屏 · 当前为主屏 ${show(s.isPrimary)} · 内置 ${show(s.isInternal)} · 混合缩放 ${show(scales.every(Number.isFinite) ? new Set(scales).size > 1 : null)}`;
    }
    if (!navigator.mediaDevices?.getUserMedia) return "设备接口不可用";
    const stream = await navigator.mediaDevices.getUserMedia({[kind]:true});
    try {
      const [track] = stream.getTracks();
      const s = track.getSettings();
      if (kind === "video") {
        const fps = track.getCapabilities?.().frameRate;
        return `${show(s.width)} × ${show(s.height)} · 当前帧率 ${show(s.frameRate)} · 范围 ${show(fps?.min)}–${show(fps?.max)} · 朝向 ${show(s.facingMode)}`;
      }
      return `采样率 ${show(s.sampleRate)} Hz · 声道 ${show(s.channelCount)} · 回声消除 ${show(s.echoCancellation)} · 降噪 ${show(s.noiseSuppression)} · 自动增益 ${show(s.autoGainControl)}`;
    } finally {
      for (const track of stream.getTracks()) track.stop();
    }
  }
  document.querySelectorAll("button").forEach(button => {
    button.onclick = async () => {
      const out = button.nextElementSibling;
      button.disabled = true;
      out.textContent = "等待浏览器完成授权…";
      try { out.textContent = await read(button.dataset.kind); }
      catch (err) {
        out.textContent = err.name === "NotAllowedError" ? "未获权限或策略受限" : "未能取得参数：" + err.name;
      } finally { button.disabled = false; }
    };
  });
})();

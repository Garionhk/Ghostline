// Phase 0 shell: ask the Rust side for basic app info over the Tauri bridge.
async function loadInfo() {
  const invoke = window.__TAURI__?.core?.invoke;
  if (!invoke) return;
  try {
    const info = await invoke("app_info");
    document.getElementById("version").textContent = info.version;
    document.getElementById("data-dir").textContent = info.data_dir;
  } catch (err) {
    document.getElementById("data-dir").textContent = `error: ${err}`;
  }
}

loadInfo();

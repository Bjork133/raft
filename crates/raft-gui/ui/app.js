import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { confirm, open, save } from "@tauri-apps/plugin-dialog";

const $ = (selector) => document.querySelector(selector);
const $$ = (selector) => [...document.querySelectorAll(selector)];
let mode = "encrypt";
let keyMode = "hex";
let busy = false;
let toastTimer;
let qrPayload = "";

const defaults = { theme: "dark", accent: "#7c5cff", radius: 14, scale: 100, compact: false, customCss: "" };

function toast(message, type = "success") {
  const element = $("#toast");
  element.textContent = message;
  element.className = `toast ${type}`;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => element.classList.add("hidden"), 6500);
}

function basename(path) {
  return path.split(/[\\/]/).pop() || "";
}

function stem(path) {
  return basename(path).replace(/\.[^.]+$/, "");
}

function showPage(page) {
  $$(".page").forEach((element) => element.classList.add("hidden"));
  $(`#${page}-page`).classList.remove("hidden");
  $$(".nav-item").forEach((element) => element.classList.remove("active"));
  const nav = page === "crypto" ? $(`.nav-item[data-mode="${mode}"]`) : $(`.nav-item[data-page="${page}"]`);
  nav?.classList.add("active");
  const titles = { crypto: mode === "encrypt" ? "Шифрование" : "Расшифровка", inspector: "Инспектор", settings: "Оформление" };
  $("#page-title").textContent = titles[page];
}

function setMode(nextMode) {
  mode = nextMode;
  showPage("crypto");
  const encrypting = mode === "encrypt";
  $("#advanced-card").classList.toggle("hidden", !encrypting);
  $("#folder-source-wrap").classList.toggle("hidden", !encrypting);
  $("#action-heading").textContent = encrypting ? "Создать контейнер" : "Восстановить данные";
  $("#action-description").textContent = encrypting ? "Данные будут зашифрованы локально с проверкой целостности." : "HMAC будет проверен до создания расшифрованного файла.";
  $("#execute").innerHTML = encrypting ? "Зашифровать <span>↗</span>" : "Расшифровать <span>↙</span>";
  $("#source").placeholder = encrypting ? "Выберите файл или папку…" : "Выберите контейнер или его часть…";
  $("#result-card").classList.add("hidden");
}

function setKeyMode(nextMode) {
  keyMode = nextMode;
  $$("#key-tabs button").forEach((button) => button.classList.toggle("active", button.dataset.key === keyMode));
  ["hex", "phrase", "folder", "keyfile"].forEach((name) => $(`#key-${name}-panel`).classList.toggle("hidden", name !== keyMode));
}

async function chooseSource() {
  const selected = await open({ directory: mode === "encrypt" && $("#folder-source").checked, multiple: false });
  if (!selected) return;
  $("#source").value = selected;
  if (!$("#destination").value) {
    $("#destination").value = mode === "encrypt" ? `${selected}.enc` : `${selected.replace(/\.enc$/i, "")}.dec`;
  }
}

async function chooseDestination() {
  const selected = await save({ defaultPath: $("#destination").value || (mode === "encrypt" ? "container.enc" : "restored.dec") });
  if (selected) $("#destination").value = selected;
}

async function chooseFile(target, filters = undefined) {
  const selected = await open({ multiple: false, directory: false, filters });
  if (selected) $(target).value = selected;
}

async function materialFor(requestedMode = keyMode, dual = false) {
  if (dual) {
    const dualMode = $("#dual-mode").value;
    if (["hex", "phrase"].includes(dualMode)) return $("#dual-key").value;
    return (await invoke("resolve_key", { request: { mode: dualMode, src: $("#dual-key").value, material: "", targetStem: null } }));
  }
  if (requestedMode === "hex") return $("#hex-key").value;
  if (requestedMode === "phrase") return $("#phrase-key").value;
  const source = requestedMode === "keyfile" ? $("#keyfile-path").value : $("#source").value;
  const targetStem = requestedMode === "folder" ? stem(mode === "encrypt" ? $("#destination").value : $("#source").value) : null;
  return invoke("resolve_key", { request: { mode: requestedMode, src: source, material: "", targetStem } });
}

async function generateKey(showQr = false) {
  const key = await invoke("new_key");
  setKeyMode("hex");
  $("#hex-key").value = key;
  if (showQr) await showQrCode(key);
}

async function showQrCode(explicitKey = null) {
  try {
    let key = explicitKey || await materialFor();
    if (!key) throw new Error("Сначала введите или выберите ключ");
    const prefix = !explicitKey && keyMode === "phrase" ? "raft-phrase://" : "raft-key://";
    qrPayload = `${prefix}${key}`;
    $("#qr-image").innerHTML = await invoke("make_qr", { payload: qrPayload });
    $("#qr-payload").value = qrPayload;
    $("#qr-dialog").showModal();
  } catch (error) {
    toast(String(error), "error");
  }
}

function setBusy(value) {
  busy = value;
  $("#execute").disabled = value;
  $("#progress-text").textContent = value ? "Обработка…" : "Ожидание";
  if (value) {
    $("#result-card").classList.add("hidden");
    updateProgress({ done: 0, total: 1 });
  }
}

function updateProgress({ done, total }) {
  const percent = total > 0 ? Math.min(100, Math.round(done * 100 / total)) : 0;
  $("#progress-bar").style.width = `${percent}%`;
  $("#progress-percent").textContent = `${percent}%`;
}

async function execute() {
  if (busy) return;
  const src = $("#source").value;
  const dst = $("#destination").value;
  if (!src || !dst) return toast("Укажите источник и путь сохранения", "error");
  try {
    const keyMaterial = await materialFor();
    if (!keyMaterial && keyMode !== "folder") throw new Error("Укажите ключ или парольную фразу");
    if (mode === "encrypt" && $("#shred").checked) {
      const approved = await confirm("Исходные файлы будут перезаписаны и удалены после успешного шифрования. Продолжить?", { title: "Необратимая операция", kind: "warning" });
      if (!approved) return;
    }
    setBusy(true);
    if (mode === "encrypt") {
      let dual = null;
      if ($("#dual-enabled").checked) {
        const dualMode = $("#dual-mode").value;
        dual = { src: $("#dual-source").value, keyMode: dualMode, keyMaterial: await materialFor(dualMode, true) };
        if (!dual.src || (!dual.keyMaterial && dualMode !== "folder")) throw new Error("Заполните файл и ключ второго слоя");
      }
      const request = {
        src, dst, keyMode, keyMaterial,
        options: {
          saveOrigName: $("#save-name").checked || keyMode === "folder",
          ttlSeconds: Number($("#ttl").value) || null,
          compress: $("#compress").checked,
          coverImagePath: $("#cover").value || null,
          numParts: Number($("#parts").value),
          dual,
          shredSource: $("#shred").checked,
        },
      };
      const result = await invoke("encrypt", { request });
      showResult("Контейнер создан", result.parts.map((path) => path).join("\n"));
      toast(result.parts.length > 1 ? `Создано частей: ${result.parts.length}` : "Шифрование завершено");
    } else {
      const result = await invoke("decrypt", { request: { src, dst, keyMode, keyMaterial } });
      showResult(result.isSecretLayer ? "Открыт секретный слой" : result.isDir ? `Папка восстановлена (${result.extractedFiles} файлов)` : "Файл восстановлен", result.finalPath);
      toast(result.isSecretLayer ? "Вскрыт секретный слой" : "Расшифровка завершена");
    }
    updateProgress({ done: 1, total: 1 });
    $("#progress-text").textContent = "Готово";
  } catch (error) {
    toast(String(error), "error");
    $("#progress-text").textContent = "Ошибка";
  } finally {
    setBusy(false);
  }
}

function showResult(title, path) {
  $("#result-title").textContent = title;
  $("#result-path").textContent = path;
  $("#result-card").classList.remove("hidden");
}

function clearForm() {
  ["#source", "#destination", "#hex-key", "#phrase-key", "#keyfile-path", "#cover", "#dual-source", "#dual-key"].forEach((selector) => $(selector).value = "");
  ["#save-name", "#compress", "#shred", "#dual-enabled"].forEach((selector) => $(selector).checked = false);
  $("#parts").value = 1;
  $("#ttl").value = 0;
  $("#dual-fields").classList.add("hidden");
  $("#result-card").classList.add("hidden");
  updateProgress({ done: 0, total: 1 });
}

async function inspect() {
  const path = $("#inspect-source").value;
  if (!path) return toast("Выберите контейнер", "error");
  try {
    const report = await invoke("inspect", { path });
    const fields = report.valid ? [
      ["Формат", `RAFTCRPT v${report.version}`], ["Размер", `${report.totalFileSize.toLocaleString()} Б`],
      ["Шифртекст", report.isDualLayer ? "Двойной слой" : `${report.payloadSize.toLocaleString()} Б`],
      ["Обложка", report.magicOffset ? `${report.magicOffset} Б` : "Нет"], ["Сжатие", report.isCompressed ? "Да" : "Нет"],
      ["Папка", report.isDirArchive ? "ZIP внутри" : "Нет"], ["Расширение", report.origExt || "—"], ["Имя", report.origName || "Не сохранено"],
      ["Срок жизни", report.expireTs ? new Date(report.expireTs * 1000).toLocaleString() : "Бессрочно"],
      ["Части", report.isMultipart ? `${report.foundParts.length} / ${report.totalParts}` : "Один файл"],
    ] : [["Контейнер не распознан", report.missingParts?.length ? `Отсутствуют части: ${report.missingParts.join(", ")}` : "Сигнатура RAFTCRPT не найдена"]];
    $("#inspect-result").replaceChildren(...fields.map(([label, value]) => {
      const item = document.createElement("div"); item.className = "metadata-item";
      const caption = document.createElement("span"); caption.textContent = label;
      const content = document.createElement("strong"); content.textContent = value;
      item.append(caption, content); return item;
    }));
  } catch (error) { toast(String(error), "error"); }
}

function hexRgb(hex) {
  const value = hex.replace("#", "");
  return [0, 2, 4].map((offset) => parseInt(value.slice(offset, offset + 2), 16)).join(", ");
}

function applyTheme(settings = null, persist = true) {
  const current = settings || {
    theme: $("#theme").value, accent: $("#accent").value, radius: Number($("#radius").value),
    scale: Number($("#scale").value), compact: $("#compact").checked, customCss: $("#custom-css").value,
  };
  const root = document.documentElement;
  root.dataset.theme = current.theme;
  root.style.setProperty("--accent", current.accent);
  root.style.setProperty("--accent-rgb", hexRgb(current.accent));
  root.style.setProperty("--radius", `${current.radius}px`);
  root.style.setProperty("--font-scale", current.scale / 100);
  root.classList.toggle("compact", current.compact);
  $("#user-css").textContent = current.customCss;
  Object.entries(current).forEach(([key, value]) => {
    const id = key === "customCss" ? "#custom-css" : `#${key}`;
    const input = $(id);
    if (!input) return;
    if (input.type === "checkbox") input.checked = value; else input.value = value;
  });
  $("#scale-output").textContent = `${current.scale}%`;
  if (persist) localStorage.setItem("raft-ui", JSON.stringify(current));
}

$("#user-css")?.remove();
const userStyle = document.createElement("style"); userStyle.id = "user-css"; document.head.append(userStyle);
try { applyTheme({ ...defaults, ...JSON.parse(localStorage.getItem("raft-ui") || "{}") }, false); } catch { applyTheme(defaults, false); }

$$(".nav-item[data-mode]").forEach((button) => button.addEventListener("click", () => setMode(button.dataset.mode)));
$$(".nav-item[data-page]").forEach((button) => button.addEventListener("click", () => showPage(button.dataset.page)));
$$("#key-tabs button").forEach((button) => button.addEventListener("click", () => setKeyMode(button.dataset.key)));
$("#pick-source").addEventListener("click", chooseSource);
$("#pick-destination").addEventListener("click", chooseDestination);
$("#pick-keyfile").addEventListener("click", () => chooseFile("#keyfile-path"));
$("#pick-cover").addEventListener("click", () => chooseFile("#cover", [{ name: "Изображения", extensions: ["png", "jpg", "jpeg", "gif"] }]));
$("#clear-cover").addEventListener("click", () => $("#cover").value = "");
$("#pick-dual-source").addEventListener("click", () => chooseFile("#dual-source"));
$("#dual-keyfile-pick").addEventListener("click", () => chooseFile("#dual-key"));
$("#dual-mode").addEventListener("change", () => {
  const file = $("#dual-mode").value === "keyfile";
  $("#dual-keyfile-pick").classList.toggle("hidden", !file);
  $("#dual-key").type = file ? "text" : "password";
});
$("#advanced-toggle").addEventListener("click", () => {
  const hidden = $("#advanced-content").classList.toggle("hidden");
  $("#advanced-toggle").setAttribute("aria-expanded", String(!hidden));
});
$("#dual-enabled").addEventListener("change", (event) => $("#dual-fields").classList.toggle("hidden", !event.target.checked));
$("#generate-key").addEventListener("click", () => generateKey());
$("#show-key-qr").addEventListener("click", () => showQrCode());
$("#key-qr-top").addEventListener("click", () => showQrCode());
$("#close-qr").addEventListener("click", () => $("#qr-dialog").close());
$("#copy-qr").addEventListener("click", async () => { await navigator.clipboard.writeText(qrPayload); toast("Ключ скопирован"); });
$("#save-qr").addEventListener("click", async () => {
  const path = await save({ defaultPath: "raft-key.svg", filters: [{ name: "SVG", extensions: ["svg"] }] });
  if (path) { await invoke("save_qr", { payload: qrPayload, path }); toast(`QR сохранён: ${path}`); }
});
$("#execute").addEventListener("click", execute);
$("#clear").addEventListener("click", clearForm);
$("#pick-inspect").addEventListener("click", () => chooseFile("#inspect-source"));
$("#inspect-run").addEventListener("click", inspect);
$("#scale").addEventListener("input", () => $("#scale-output").textContent = `${$("#scale").value}%`);
$("#apply-theme").addEventListener("click", () => { applyTheme(); toast("Оформление сохранено"); });
$("#reset-theme").addEventListener("click", () => { applyTheme(defaults); toast("Оформление сброшено"); });
await listen("crypto-progress", (event) => updateProgress(event.payload));
setMode("encrypt");

import { useEffect, useRef, useState } from "react";
import { Button } from "./components/ui/button";

const limit = 25_000_000;
const pending = "The file is still arriving.";
const images: Record<string, string> = { png: "image/png", jpg: "image/jpeg", jpeg: "image/jpeg", gif: "image/gif", webp: "image/webp", avif: "image/avif" };

export type FileAddress = { channel: string; peer?: string; cursor: number; message: string };
export type Attachment = { name: string; size: number };

async function request(path: string, body: BodyInit, contentType: string, signal?: AbortSignal) {
  const response = await fetch(path, {
    method: "POST", body, signal,
    headers: { Authorization: `Bearer ${sessionStorage.getItem("howl.session")}`, "Content-Type": contentType },
  });
  if (!response.ok) {
    const reason = await response.json().catch(() => ({}));
    throw new Error(reason.error ?? `File request failed (${response.status}).`);
  }
  return response;
}

async function read(address: FileAddress, signal?: AbortSignal) {
  const response = await request("/api/files/read", JSON.stringify(address), "application/json", signal);
  return response.status === 202 ? undefined : response.blob();
}

function staticPage(html: string) {
  const template = document.createElement("template");
  template.innerHTML = html;
  template.content.querySelectorAll("base,meta,link,script,form,iframe,frame,object,embed,svg,math").forEach(node => node.remove());
  const attributes = ["href", "ping", "target", "src", "srcset", "poster", "background", "data"];
  template.content.querySelectorAll(attributes.map(name => `[${name}]`).join(",")).forEach(node => {
    for (const name of attributes) {
      const value = node.getAttribute(name);
      if (name === "src" && node.localName === "img" && value && /^data:image\/(png|jpe?g|gif|webp|avif);base64,/i.test(value)) continue;
      node.removeAttribute(name);
    }
  });
  return `<!doctype html><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">${template.innerHTML}`;
}

export function AttachFile({ address }: { address: FileAddress }) {
  const input = useRef<HTMLInputElement>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function upload(file: File) {
    setError("");
    if (!file.size || file.size > limit) {
      setError("Choose a file between 1 byte and 25 MB.");
      return;
    }
    setBusy(true);
    try {
      const query = new URLSearchParams({ channel: address.channel, cursor: String(address.cursor), message: address.message, name: file.name });
      if (address.peer) query.set("peer", address.peer);
      const response = await request(`/api/files/upload?${query}`, file, "application/octet-stream");
      await response.json();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not attach the file.");
    } finally { setBusy(false); }
  }
  return <div className="thread-file-picker">
    <input type="file" hidden ref={input} onChange={event => {
      const file = event.currentTarget.files?.[0];
      event.currentTarget.value = "";
      if (file) void upload(file);
    }} />
    <Button type="button" variant="ghost" disabled={busy} onClick={() => input.current?.click()}>{busy ? "Attaching…" : "Attach file"}</Button>
    {error && <span className="chat-error" role="alert">{error}</span>}
  </div>;
}

export function ThreadAttachment({ file, channel, peer, cursor, message }: FileAddress & { file: Attachment }) {
  const extension = file.name.split(".").at(-1)?.toLowerCase() ?? "";
  const image = Object.hasOwn(images, extension) ? images[extension] : undefined;
  const html = extension === "html" || extension === "htm";
  const [expanded, setExpanded] = useState(false);
  const [preview, setPreview] = useState<string>();
  const [error, setError] = useState("");
  const [downloading, setDownloading] = useState(false);
  useEffect(() => {
    if (!image && !expanded) return;
    const controller = new AbortController();
    let url: string | undefined;
    let retry: number;
    const load = async () => {
      try {
        const content = await read({ channel, peer, cursor, message }, controller.signal);
        if (controller.signal.aborted) return;
        if (!content) {
          retry = window.setTimeout(load, 2500);
          return;
        }
        const body = image ? new Blob([content], { type: image }) : new Blob([staticPage(await content.text())], { type: "text/html;charset=utf-8" });
        if (controller.signal.aborted) return;
        url = URL.createObjectURL(body);
        setPreview(url);
      } catch (reason) {
        if (!controller.signal.aborted) setError(reason instanceof Error ? reason.message : "Could not open the preview.");
      }
    };
    void load();
    return () => { controller.abort(); window.clearTimeout(retry); if (url) URL.revokeObjectURL(url); };
  }, [channel, peer, cursor, message, image, expanded]);

  async function download() {
    setDownloading(true);
    setError("");
    try {
      const content = await read({ channel, peer, cursor, message });
      if (!content) { setError(pending); return; }
      const url = URL.createObjectURL(content);
      const link = document.createElement("a");
      link.href = url;
      link.download = file.name;
      link.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not download the file.");
    } finally { setDownloading(false); }
  }

  return <div className="thread-attachment">
    <div className="thread-attachment-header"><span>{file.name}</span><small>{new Intl.NumberFormat(undefined, { maximumFractionDigits: 1 }).format(file.size >= 1_000_000 ? file.size / 1_000_000 : file.size >= 1000 ? file.size / 1000 : file.size)} {file.size >= 1_000_000 ? "MB" : file.size >= 1000 ? "KB" : "B"}</small></div>
    {image && preview && <img src={preview} alt={file.name} />}
    {html && expanded && preview && <iframe title={`Preview of ${file.name}`} src={preview} sandbox="" />}
    {(image || expanded) && !preview && !error && <p className="chat-meta" role="status">{pending}</p>}
    {error && <p className="chat-error" role="alert">{error}</p>}
    <div className="thread-attachment-actions">
      {html && <Button type="button" variant="link" size="sm" aria-expanded={expanded} onClick={() => { setPreview(undefined); setError(""); setExpanded(!expanded); }}>{expanded ? "Close preview" : "Preview HTML"}</Button>}
      <Button type="button" variant="outline" size="sm" disabled={downloading} onClick={() => void download()}>{downloading ? "Downloading…" : "Download"}</Button>
    </div>
  </div>;
}

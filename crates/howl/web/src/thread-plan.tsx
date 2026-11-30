import { useId, useState, type ReactNode } from "react";
import Markdown from "markdown-to-jsx/react";

import { Button } from "./components/ui/button";

type Revision = { id: string; sender: string; time: number; update: string };
export type PlanHistory = { revisions: Revision[]; document: { id: string; markdown: string } | null };

function PlanLink({ href, children }: { href?: string; children?: ReactNode }) {
  return href && /^https?:\/\//i.test(href)
    ? <a href={href} target="_blank" rel="noreferrer">{children}</a>
    : <span>{children}</span>;
}

const markdownOptions = {
  disableParsingRawHTML: true,
  ignoreHTMLBlocks: true,
  overrides: {
    a: PlanLink,
    img: ({ alt }: { alt?: string }) => <span>{alt}</span>,
  },
};

function download(markdown: string, version: number) {
  const url = URL.createObjectURL(new Blob([markdown], { type: "text/markdown;charset=utf-8" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = `plan-v${version}.md`;
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function ThreadPlan({ history, error, revision, select, name }: {
  history?: PlanHistory;
  error?: string;
  revision?: string;
  select: (id?: string) => void;
  name: (id: string) => string;
}) {
  const [open, setOpen] = useState(false);
  const previewId = useId();
  const revisions = history?.revisions ?? [];
  const selected = revision ?? revisions[0]?.id;
  const version = revisions.length - revisions.findIndex(item => item.id === selected);
  const markdown = history?.document?.id === selected ? history?.document?.markdown : undefined;
  if (!revisions.length && !error) return null;
  return <section className="thread-plan" aria-label="Thread plan">
    {revisions.length > 0 && <div className="thread-plan-actions">
      <Button type="button" variant="link" size="sm" className="px-0" aria-expanded={open && !revision}
        aria-controls={previewId} onClick={() => { select(); setOpen(true); }}>Open latest plan</Button>
      {open && <Button type="button" variant="ghost" size="sm" onClick={() => setOpen(false)}>Close preview</Button>}
    </div>}
    {error && <p className="chat-error" role="alert">Could not load the plan. {error}</p>}
    {revisions.length > 0 && <details className="thread-plan-history">
      <summary>Revision history ({revisions.length})</summary>
      <ol>{revisions.map((item, index) => <li key={item.id}>
        <Button type="button" variant="ghost" size="sm" aria-current={selected === item.id && open ? "true" : undefined}
          onClick={() => { select(index ? item.id : undefined); setOpen(true); }}>v{revisions.length - index}{!index && " · Latest"}</Button>
        <div><p>{item.update}</p><span>{name(item.sender)} · {new Date(item.time * 1000).toLocaleString([], { dateStyle: "medium", timeStyle: "short" })}</span></div>
      </li>)}</ol>
    </details>}
    <div id={previewId} hidden={!open}>
      {open && (markdown !== undefined ? <>
        <div className="thread-plan-document">
          <h3>Plan v{version}</h3>
          <Button type="button" variant="outline" size="sm" onClick={() => download(markdown, version)}>Download Markdown</Button>
        </div>
        <div className="thread-plan-markdown"><Markdown options={markdownOptions}>{markdown}</Markdown></div>
      </> : !error && <p role="status" className="chat-meta">Loading plan…</p>)}
    </div>
  </section>;
}

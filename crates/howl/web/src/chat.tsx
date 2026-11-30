import { useEffect, useRef, useState, type FormEvent } from "react";

import { Button } from "./components/ui/button";
import { Badge } from "./components/ui/badge";
import { Input } from "./components/ui/input";
import { Textarea } from "./components/ui/textarea";
import { ThreadPlan, type PlanHistory } from "./thread-plan";
import { AttachFile, ThreadAttachment, type Attachment, type FileAddress } from "./thread-attachment";

type Api = <T>(action: string, fields?: Record<string, unknown>) => Promise<T>;
type Peer = { id: string; name: string | null; can_respond?: boolean };
type Channel = { id: string; name: string; peers: Peer[]; unread: number | null; source?: string | null; responder?: string | null; responder_unavailable?: boolean; can_set_responder?: boolean };
type InviteSource = { id: string; peers: Peer[] };
type Overview = { device: string; enrolled: boolean; channels: Channel[]; invite_source?: InviteSource | null };
type Message = { channel: string; cursor: number; message: string; sender: string; text: string; time: number; role: string | null; in_reply_to?: string; integration?: string; responder?: string; attachment?: Attachment };
type ReplyActivity = { message: string; device: string };
type Page = { events: Omit<Message, "channel">[]; cursor: number; reply_activity_until: number | null; channel_reply_activity?: ReplyActivity[]; gap: boolean; more: boolean };
type TaskState = { status: "ready" | "held" | "cancelled" } | { status: "claimed"; holder: string; expires_at: number } | { status: "completed" | "failed"; holder: string };
type Task = { task: string; owner: string; text: string; state: TaskState; ready: boolean; needs?: string[]; waiting_for?: string[]; pickup?: string | null; claim_after?: number | null; labels?: string[] };
type Update = { action: string; actor: string; request: string; text: string | null };
type TaskThread = Task & { updates: Update[] };
type TaskGroup = { channel: string; tasks: Task[] };
type Pane = { kind: "message"; root: Message; peer?: string } | { kind: "task"; id: string; channel: string };

const short = (id: string) => id.slice(0, 8);
const time = (seconds: number) => new Date(seconds * 1000).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
const problem = (reason: unknown) => reason instanceof Error ? reason.message : "Howl could not complete the request.";
const taskLabels = (value: string) => value.split(",").map(label => label.trim()).filter(Boolean);

function usePoll<T>(load: () => Promise<T>, key: string, delay: number, revision: number | string = 0) {
  const [snapshot, setSnapshot] = useState<{ key: string; data?: T; error?: string }>();
  const read = useRef(load);
  read.current = load;
  useEffect(() => {
    if (!key) return;
    let active = true;
    let timer: number;
    const update = async () => {
      try {
        const data = await read.current();
        if (active) setSnapshot({ key, data });
      } catch (reason) {
        if (active) setSnapshot(previous => ({ key, data: previous?.key === key ? previous.data : undefined, error: problem(reason) }));
      }
      if (active && delay) timer = window.setTimeout(update, delay);
    };
    void update();
    return () => { active = false; window.clearTimeout(timer); };
  }, [key, delay, revision]);
  return snapshot?.key === key ? snapshot : undefined;
}

function useTimeline(api: Api, channelKeys: string, peer?: string) {
  const scope = `${channelKeys}/${peer ?? ""}`;
  const [snapshot, setSnapshot] = useState<{ scope: string; messages: Message[]; working: boolean; channelActivity: ReplyActivity[]; gap: boolean; error?: string }>();
  useEffect(() => {
    if (!channelKeys) return;
    let active = true;
    let timer: number;
    const cursors = new Map<string, number>();
    const channels = channelKeys.split(",");
    const update = async () => {
      let delay = 1000;
      try {
        const results = await Promise.all(channels.map(async channel => ({
          channel, page: await api<Page>("chat_events", { channel, peer, after: cursors.get(channel) ?? 0 }),
        })));
        if (!active) return;
        for (const result of results) cursors.set(result.channel, result.page.cursor);
        const events = results.flatMap(({ channel, page }) => page.events.map(message => ({ ...message, channel })));
        setSnapshot(previous => {
          const current = previous?.scope === scope ? previous : undefined;
          const messages = current?.messages ?? [];
          const cursors = new Set(messages.map(message => message.cursor));
          const unseen = events.filter(message => !cursors.has(message.cursor));
          return {
            scope, messages: unseen.length ? [...messages, ...unseen].sort((a, b) => a.cursor - b.cursor).slice(-240) : messages,
            working: results.some(({ page }) => (page.reply_activity_until ?? 0) * 1000 > Date.now()),
            channelActivity: results.flatMap(({ page }) => page.channel_reply_activity ?? []),
            gap: Boolean(current?.gap || results.some(({ page }) => page.gap)),
          };
        });
        if (results.some(({ page }) => page.more)) delay = 25;
      } catch (reason) {
        if (active) setSnapshot(previous => ({ scope, messages: [], working: false, channelActivity: [], gap: false,
          ...(previous?.scope === scope ? previous : {}), error: problem(reason) }));
        delay = 2500;
      }
      if (active) timer = window.setTimeout(update, delay);
    };
    void update();
    return () => { active = false; window.clearTimeout(timer); };
  }, [api, channelKeys, peer, scope]);
  return snapshot?.scope === scope ? snapshot : undefined;
}

function Text({ text }: { text: string }) {
  return <div className="chat-text">{text.split(/(```[^\n]*\n[\s\S]*?```)/g).map((block, index) =>
    block.startsWith("```") && block.endsWith("```")
      ? <pre key={index}><code>{block.slice(block.indexOf("\n") + 1, -3).trimEnd()}</code></pre>
      : <span key={index}>{block.split(/(`[^`\n]+`|https?:\/\/[^\s<>"`]+[^\s<>"`.,;:!?)\]])/g).map((part, offset) =>
        part.startsWith("`") && part.endsWith("`") && part.length > 1 ? <code key={offset}>{part.slice(1, -1)}</code>
          : /^https?:\/\//.test(part) ? <a key={offset} href={part} target="_blank" rel="noreferrer">{part}</a> : part)}</span>)}</div>;
}

function MessagePlans({ api, pane, latest, name }: { api: Api; pane: Extract<Pane, { kind: "message" }>; latest: number; name: (id: string) => string }) {
  const [revision, select] = useState<string>();
  const history = usePoll(() => api<PlanHistory>("thread_plans", {
    channel: pane.root.channel, peer: pane.peer, root: pane.root.message, revision,
  }), pane.root.message, 0, `${latest}/${revision ?? ""}`);
  return <ThreadPlan history={history?.data} error={history?.error} revision={revision} select={select} name={name} />;
}

function PickupOptions({ peers, value }: { peers: Peer[]; value?: string }) {
  return <><option value="">Manual</option><option value="any">Any enabled agent</option>
    {peers.filter(peer => peer.can_respond).map(peer => <option key={peer.id} value={peer.id}>{peer.name ?? `Device ${short(peer.id)}`}</option>)}
    {value && value !== "any" && !peers.some(peer => peer.can_respond && peer.id === value) && <option value={value} disabled>Unavailable device</option>}
  </>;
}

type PlanStep = { key: string; text: string; pickup: string; labels: string; needs: string[] };
const planStep = (index: number): PlanStep => ({ key: `task-${index}`, text: "", pickup: "", labels: "", needs: [] });

function TaskPlan({ channel, api, close, created }: { channel: Channel; api: Api; close: () => void; created: (task: string) => void }) {
  const [steps, setSteps] = useState(() => [planStep(1), planStep(2)]);
  const next = useRef(3);
  const request = useRef<{ body: string; nonce: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const existing = usePoll(() => api<{ tasks: Task[] }>("channel_tasks", { channel: channel.id }), channel.id, 4000);
  const edit = (key: string, fields: Partial<PlanStep>) => setSteps(previous => previous.map(step => step.key === key ? { ...step, ...fields } : step));
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy || steps.some(step => !step.text.trim())) return;
    setBusy(true);
    setError("");
    try {
      const tasks = steps.map(step => ({ ...step, text: step.text.trim(), labels: taskLabels(step.labels), pickup: step.pickup || undefined }));
      const body = JSON.stringify(tasks);
      if (request.current?.body !== body) request.current = { body, nonce: crypto.randomUUID().replaceAll("-", "") };
      const result = await api<{ tasks: { task: string }[] }>("create_task_plan", { channel: channel.id, plan: { tasks, nonce: request.current.nonce } });
      created(result.tasks[0].task);
    } catch (reason) {
      setError(problem(reason));
    } finally {
      setBusy(false);
    }
  }
  return <form className="chat-compose chat-plan" onSubmit={submit}>
    <h2>Task plan</h2>
    {steps.map((step, index) => {
      const options = [...steps.filter(item => item.key !== step.key).map(item => [item.key, item.text.trim() || item.key]), ...(existing?.data?.tasks ?? []).map(task => [task.task, task.text])];
      return <fieldset key={step.key} disabled={busy}>
        <legend>Task {index + 1}</legend>
        <Textarea aria-label={`Task ${index + 1} description`} required value={step.text} onChange={event => edit(step.key, { text: event.target.value })} />
        <div className="chat-task-options">
          <label>Pickup <select value={step.pickup} onChange={event => edit(step.key, { pickup: event.target.value })}><PickupOptions peers={channel.peers} value={step.pickup} /></select></label>
          <Input aria-label={`Task ${index + 1} labels`} placeholder="Labels, comma-separated" value={step.labels} onChange={event => edit(step.key, { labels: event.target.value })} />
          {!!options.length && <label>Depends on <select value="" disabled={step.needs.length === 8} onChange={event => edit(step.key, { needs: [...step.needs, event.target.value] })}>
            <option value="" disabled>Add a prerequisite</option>
            {options.filter(([id]) => !step.needs.includes(id)).map(([id, title]) => <option key={id} value={id}>{title.split("\n")[0].slice(0, 80)}</option>)}
          </select></label>}
          {step.needs.map(id => <Button type="button" key={id} variant="outline" size="sm" onClick={() => edit(step.key, { needs: step.needs.filter(need => need !== id) })}>Remove {options.find(option => option[0] === id)?.[1].split("\n")[0].slice(0, 36) ?? short(id)}</Button>)}
          {steps.length > 1 && <Button type="button" variant="ghost" size="sm" onClick={() => setSteps(previous => previous.filter(item => item.key !== step.key).map(item => ({ ...item, needs: item.needs.filter(need => need !== step.key) })))}>Remove task {index + 1}</Button>}
        </div>
      </fieldset>;
    })}
    {(error || existing?.error) && <p className="chat-error" role="alert">{error || existing?.error}</p>}
    <div className="chat-compose-actions">
      <Button type="button" variant="outline" disabled={busy || steps.length === 12} onClick={() => setSteps([...steps, planStep(next.current++)])}>Add task</Button>
      <Button type="button" variant="ghost" disabled={busy} onClick={close}>Close</Button>
      <Button type="submit" disabled={busy || steps.some(step => !step.text.trim())}>{busy ? "Creating…" : "Create plan"}</Button>
    </div>
  </form>;
}

function Composer({ destination, taskChannel, api, reply, send, planCreated, attachment }: { destination: string; taskChannel?: Channel; api: Api; reply?: boolean; send: (text: string, task?: { needs: string[]; pickup?: string; labels: string[] }) => Promise<void>; planCreated?: (task: string) => void; attachment?: FileAddress }) {
  const [value, setValue] = useState("");
  const [task, setTask] = useState(false);
  const [needs, setNeeds] = useState<string[]>([]);
  const [pickup, setPickup] = useState("");
  const [labels, setLabels] = useState("");
  const [planning, setPlanning] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const prerequisites = usePoll(() => api<{ tasks: Task[] }>("channel_tasks", { channel: taskChannel?.id }), task ? taskChannel?.id ?? "" : "", 4000);
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy || !value.trim()) return;
    setBusy(true);
    setError("");
    try {
      await send(value.trim(), task ? { needs, pickup: pickup || undefined, labels: taskLabels(labels) } : undefined);
      setValue("");
      setTask(false);
      setNeeds([]);
      setPickup("");
      setLabels("");
    } catch (reason) {
      setError(problem(reason));
    } finally {
      setBusy(false);
    }
  }
  if (planning && taskChannel && planCreated) return <TaskPlan api={api} channel={taskChannel} close={() => setPlanning(false)} created={id => { setPlanning(false); planCreated(id); }} />;
  return <form className="chat-compose" onSubmit={submit}>
    {error && <p className="chat-error" role="alert">{error}</p>}
    <div className="chat-prompt"><span aria-hidden="true">&gt;</span><Textarea
      className="min-h-14 rounded-none border-0 bg-transparent px-0 focus-visible:ring-0 disabled:bg-transparent dark:bg-transparent dark:disabled:bg-transparent"
      aria-label={task ? "Task description" : reply ? "Thread reply" : "Message"} placeholder={task ? "Describe the task" : reply ? "Reply to thread" : `Message ${destination}`}
      rows={2} value={value} disabled={busy} onChange={event => setValue(event.target.value)} onKeyDown={event => {
        if (event.key === "Enter" && !event.shiftKey && !event.nativeEvent.isComposing) {
          event.preventDefault();
          event.currentTarget.form?.requestSubmit();
        }
      }} /></div>
    {task && <div className="chat-task-options">
      <label>Pickup
        <select value={pickup} disabled={busy} onChange={event => setPickup(event.target.value)}>
          <PickupOptions peers={taskChannel?.peers ?? []} value={pickup} />
        </select>
      </label>
      <Input aria-label="Task labels" placeholder="Labels, comma-separated" value={labels} disabled={busy} onChange={event => setLabels(event.target.value)} />
      {prerequisites?.data?.tasks.length ? <label>Depends on
        <select value="" disabled={busy || needs.length === 8} onChange={event => setNeeds([...needs, event.target.value])}>
          <option value="" disabled>Add a prerequisite</option>
          {prerequisites.data.tasks.filter(item => !needs.includes(item.task)).map(item => <option key={item.task} value={item.task}>{item.text.split("\n")[0].slice(0, 88)}</option>)}
        </select>
      </label> : null}
      {prerequisites?.error && <p className="chat-error" role="alert">{prerequisites.error}</p>}
      {needs.map(id => <Button type="button" key={id} variant="outline" size="sm" disabled={busy} onClick={() => setNeeds(needs.filter(item => item !== id))}>
        Remove {prerequisites?.data?.tasks.find(item => item.task === id)?.text.split("\n")[0].slice(0, 42) ?? short(id)}
      </Button>)}
    </div>}
    <div className="chat-compose-actions">
      {attachment && <AttachFile address={attachment} />}
      {taskChannel && <Button type="button" variant="outline" className="chat-compose-mode" aria-pressed={task} disabled={busy} onClick={() => setTask(!task)}>{task ? "Write a message" : "New task"}</Button>}
      {taskChannel && planCreated && !task && <Button type="button" variant="outline" disabled={busy} onClick={() => setPlanning(true)}>Plan tasks</Button>}
      <span className="chat-shortcut"><kbd>Enter</kbd> to send · <kbd>Shift+Enter</kbd> for a new line</span>
      <Button type="submit" disabled={busy || !value.trim()}>{busy ? "Sending…" : task ? "Create task" : reply ? "Reply" : "Send"}</Button>
    </div>
  </form>;
}

function TaskStatus({ task }: { task: Task }) {
  const state = ({ completed: "Done", failed: "Failed", held: "Held", cancelled: "Cancelled" } as Record<string, string>)[task.state.status]
    ?? (task.waiting_for?.length ? "Blocked" : task.claim_after ? "Waiting" : task.ready ? "Ready" : "Claimed");
  return <Badge variant="outline" className="chat-state" data-state={state}>{state}</Badge>;
}

function TaskControls({ api, channel, task, peers }: { api: Api; channel: string; task: Task; peers: Peer[] }) {
  const [assignment, setAssignment] = useState(task.pickup ?? "");
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState<{ text: string; error?: boolean }>();
  const status = task.state.status;
  async function update(action: string, fields: Record<string, unknown> = {}) {
    setBusy(true);
    setFeedback(undefined);
    try {
      const { outcome } = await api<{ outcome?: { event: string; reason?: string } }>("manage_task", { channel, command: { action, task: task.task, ...fields } });
      if (outcome?.event === "rejected") throw new Error(outcome.reason);
      if (!outcome) setFeedback({ text: "Waiting for the task update…" });
      setReason("");
    } catch (error) {
      setFeedback({ text: problem(error), error: true });
    } finally {
      setBusy(false);
    }
  }
  return <details className="chat-task-controls">
    <summary>Manage task</summary>
    <div className="chat-task-options">
      <label>Pickup <select value={assignment} disabled={busy} onChange={event => setAssignment(event.target.value)}>
        <PickupOptions peers={peers} value={assignment} />
      </select></label>
      <Button type="button" variant="outline" size="sm" disabled={busy || assignment === (task.pickup ?? "")} onClick={() => void update("reassign", { pickup: assignment || null })}>Reassign</Button>
    </div>
    <div className="chat-task-options">
      <Input aria-label="Reason for hold or cancellation" placeholder="Reason (optional)" value={reason} maxLength={1024} disabled={busy} onChange={event => setReason(event.target.value)} />
      {status === "held" ? <Button type="button" variant="outline" size="sm" disabled={busy} onClick={() => void update("resume")}>Resume</Button>
        : status === "failed" ? <Button type="button" variant="outline" size="sm" disabled={busy} onClick={() => void update("retry")}>Retry task</Button>
        : <Button type="button" variant="outline" size="sm" disabled={busy} onClick={() => void update("hold", { text: reason.trim() || "Held by the task opener." })}>Hold</Button>}
      <Button type="button" variant="outline" size="sm" disabled={busy} onClick={() => { if (window.confirm("Cancel this task?")) void update("cancel", { text: reason.trim() || "Cancelled by the task opener." }); }}>Cancel task</Button>
    </div>
    {feedback && <p className={feedback.error ? "chat-error" : "chat-meta"} role={feedback.error ? "alert" : "status"}>{feedback.text}</p>}
  </details>;
}

function RenameChannel({ name, save, close }: { name: string; save: (name: string) => Promise<void>; close: () => void }) {
  const [value, setValue] = useState(name);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  return <form className="chat-rename" onSubmit={async event => {
    event.preventDefault();
    if (saving) return;
    setSaving(true);
    setError("");
    try {
      await save(value);
      close();
    } catch (reason) {
      setError(problem(reason));
      setSaving(false);
    }
  }} onKeyDown={event => { if (event.key === "Escape" && !saving) close(); }}>
    <label>
      Channel name
      <Input autoFocus required spellCheck={false} disabled={saving} value={value} onChange={event => setValue(event.target.value)} />
    </label>
    <div className="chat-rename-actions">
      <Button type="button" variant="ghost" disabled={saving} onClick={close}>Cancel</Button>
      <Button type="submit" disabled={saving || !value.trim()}>{saving ? "Saving…" : "Save"}</Button>
    </div>
    {error && <p className="chat-error" role="alert">{error}</p>}
  </form>;
}

function CreateChannel({ source, save, close }: { source: InviteSource; save: (name: string, peers: string[], nonce: string) => Promise<void>; close: () => void }) {
  const [name, setName] = useState("");
  const [members, setMembers] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const request = useRef<{ draft: string; nonce: string } | null>(null);
  const options = [...source.peers].sort((a, b) => (a.name ?? a.id).localeCompare(b.name ?? b.id));
  return <form className="chat-create" onSubmit={async event => {
    event.preventDefault();
    if (busy || !name.trim() || !members.length) return;
    setBusy(true);
    setError("");
    try {
      const draft = JSON.stringify([name.trim(), [...members].sort()]);
      if (request.current?.draft !== draft) request.current = { draft, nonce: crypto.randomUUID().replaceAll("-", "") };
      await save(name, members, request.current.nonce);
    } catch (reason) {
      setError(problem(reason));
      setBusy(false);
    }
  }} onKeyDown={event => { if (event.key === "Escape" && !busy) close(); }}>
    <label>Channel name<Input autoFocus required spellCheck={false} placeholder="release-notes" value={name}
      disabled={busy} onChange={event => setName(event.target.value)} /></label>
    <fieldset disabled={busy}>
      <legend>Agents and devices</legend>
      {!options.length && <p className="chat-empty">No other eligible devices are available.</p>}
      <div className="chat-create-members">
        <label><input type="checkbox" checked disabled /><span>You</span></label>
        {options.map(person => <label key={person.id} title={person.id}>
          <input type="checkbox" checked={members.includes(person.id)} onChange={event => {
            const checked = event.target.checked;
            setMembers(previous => checked ? [...previous, person.id] : previous.filter(id => id !== person.id));
          }} />
          <span>{person.name ?? `Device ${short(person.id)}`}</span>
          {person.name && options.some(other => other.id !== person.id && other.name === person.name) && <code>{short(person.id)}</code>}
        </label>)}
      </div>
    </fieldset>
    {error && <p className="chat-error" role="alert">{error}</p>}
    <div className="chat-create-actions">
      <Button type="button" variant="ghost" disabled={busy} onClick={close}>Cancel</Button>
      <Button type="submit" disabled={busy || !name.trim() || !members.length}>{busy ? "Creating…" : "Create channel"}</Button>
    </div>
  </form>;
}

function ChannelResponder({ channel, name, save }: { channel: Channel; name: (id: string) => string; save: (value: string | null) => Promise<void> }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const options = channel.peers.filter(peer => peer.can_respond);
  const configured = channel.responder;
  return <div className="chat-responder">
    <label>Default responder
      <select disabled={busy || !channel.can_set_responder} defaultValue={configured ?? ""} onChange={async event => {
        const select = event.currentTarget;
        setBusy(true);
        setError("");
        try { await save(select.value || null); }
        catch (reason) { select.value = configured ?? ""; setError(problem(reason)); }
        finally { setBusy(false); }
      }}>
        <option value="">Mentions only</option>
        {options.map(peer => <option key={peer.id} value={peer.id}>{name(peer.id)}</option>)}
        {configured && !options.some(peer => peer.id === configured) && <option value={configured} disabled>{name(configured)}{channel.responder_unavailable ? " (unavailable)" : ""}</option>}
      </select>
    </label>
    {error && <span role="alert" className="chat-error">{error}</span>}
  </div>;
}

export function Chat({ api }: { api: Api }) {
  const [overviewRevision, setOverviewRevision] = useState(0);
  const overview = usePoll(() => api<Overview>("chat_overview"), "overview", 4000, overviewRevision);
  const [channelId, setChannel] = useState("");
  const [peerId, setPeer] = useState<string>();
  const [showTasks, setShowTasks] = useState(false);
  const [activity, setActivity] = useState(true);
  const [pane, setPane] = useState<Pane>();
  const [nav, setNav] = useState(false);
  const [creating, setCreating] = useState(false);
  const [renaming, setRenaming] = useState(false);
  const [atLatest, setAtLatest] = useState(true);
  const [seen, setSeen] = useState<Record<string, number>>({});
  const renameButton = useRef<HTMLButtonElement>(null);
  const createButton = useRef<HTMLButtonElement>(null);
  const end = useRef<HTMLDivElement>(null);
  const stick = useRef(true);
  const channels = overview?.data?.channels ?? [];
  const inviteSource = overview?.data?.invite_source;
  const channel = channels.find(item => item.id === channelId) ?? channels[0];
  const peer = channel?.peers.find(item => item.id === peerId);
  const timeline = useTimeline(api, showTasks ? "" : activity ? channels.map(item => item.id).join(",") : channel?.id ?? "", activity ? undefined : peer?.id);
  const messages = timeline?.messages ?? [];
  const selected = !creating && !activity && !showTasks && !peer ? channel : undefined;
  const latest = messages.at(-1)?.cursor ?? 0;
  const tasks = usePoll(() => api<{ channels: TaskGroup[] }>("open_tasks"), showTasks ? "tasks" : "", 2500);
  const thread = usePoll(() => api<{ thread: TaskThread }>("task_thread", {
    channel: pane?.kind === "task" ? pane.channel : "", task: pane?.kind === "task" ? pane.id : "",
  }), pane?.kind === "task" ? `${pane.channel}/${pane.id}` : "", 1500);
  const names = new Map(channels.flatMap(item => item.peers.map(person => [person.id, person.name] as const)));
  const channelNames = new Map(channels.map(item => [item.id, item.name]));
  const device = overview?.data?.device;
  const name = (id: string) => id === device ? "You" : names.get(id) ?? `Device ${short(id)}`;
  const author = (message: Message) => message.integration ? "Integration" : message.role === "task_update" ? "Task update" : name(message.sender);
  const activityFor = (message: Message) => {
    const agents = (timeline?.channelActivity ?? []).filter(activity => activity.message === message.message).map(activity => name(activity.device));
    return agents.length > 0 && <span role="status" className="chat-working">{agents.join(", ")} working</span>;
  };
  const openCount = tasks?.data?.channels.reduce((count, group) => count + group.tasks.length, 0);
  const channelTitle = (id: string) => `#${channelNames.get(id) ?? `channel-${short(id)}`}`;
  const destination = peer ? name(peer.id) : channel ? channelTitle(channel.id) : "Channels";

  useEffect(() => {
    if (stick.current) end.current?.scrollIntoView({ block: "end" });
  }, [timeline?.messages, showTasks, pane?.kind]);

  useEffect(() => {
    if (!selected?.unread || selected.unread <= (seen[selected.id] ?? 0) || selected.unread > latest || !atLatest || nav) return;
    let pending = false;
    const mark = async () => {
      if (pending || document.hidden || (pane && window.matchMedia("(max-width: 820px)").matches)) return;
      pending = true;
      try {
        await api("chat_read", { channel: selected.id, through: latest });
        setSeen(previous => ({ ...previous, [selected.id]: Math.max(previous[selected.id] ?? 0, latest) }));
      } catch {
        pending = false;
      }
    };
    void mark();
    document.addEventListener("visibilitychange", mark);
    window.addEventListener("resize", mark);
    return () => {
      document.removeEventListener("visibilitychange", mark);
      window.removeEventListener("resize", mark);
    };
  }, [api, selected, seen, latest, atLatest, nav, pane]);

  function select(id: string, person?: string) {
    setChannel(id);
    setPeer(person);
    setShowTasks(false);
    setActivity(false);
    setPane(undefined);
    setNav(false);
    setRenaming(false);
    setCreating(false);
    stick.current = true;
    setAtLatest(true);
  }

  function open(message: Message) {
    if (message.role === "task" || message.role === "task_update") {
      setPane({ kind: "task", id: message.in_reply_to ?? message.message, channel: message.channel });
    } else {
      const visited = new Set<string>();
      let root = message;
      while (root.in_reply_to && !visited.has(root.message)) {
        visited.add(root.message);
        const parent = messages.find(item => item.channel === root.channel && item.message === root.in_reply_to);
        if (!parent || visited.has(parent.message)) break;
        root = parent;
      }
      setPane({ kind: "message", root, peer: activity ? undefined : peer?.id });
    }
  }

  const task = thread?.data?.thread;
  const branch = new Set(pane?.kind === "message" ? [pane.root.message] : []);
  const replies = messages.filter(message => {
    if (pane?.kind !== "message" || message.channel !== pane.root.channel) return false;
    if (!branch.has(message.message) && !(message.in_reply_to && branch.has(message.in_reply_to))) return false;
    branch.add(message.message);
    return true;
  });
  if (pane?.kind === "message" && !replies.some(item => item.message === pane.root.message)) replies.unshift(pane.root);
  const heading = showTasks ? "Open tasks" : activity ? "Activity" : destination;

  return <main className="chat-shell" data-pane={Boolean(pane) && !creating} data-nav={nav} data-activity={activity && !showTasks}>
    <header className="chat-top">
      <div className="chat-brand"><Button type="button" variant="outline" className="chat-nav-toggle" aria-expanded={nav} aria-controls="conversations" onClick={() => setNav(!nav)}>Menu</Button><a href="/" className="wordmark">Howl</a></div>
      <a href="/?tools=1" className="chat-tools">Device tools</a>
    </header>
    <aside id="conversations" className="chat-sidebar" aria-label="Conversations">
      <div className="chat-sidebar-scroll">
        <Button type="button" variant="ghost" className="chat-nav-item justify-start" aria-current={activity && !showTasks ? "page" : undefined}
          onClick={() => { setActivity(true); setShowTasks(false); setPeer(undefined); setPane(undefined); setNav(false); setRenaming(false); setCreating(false); stick.current = true; }}>Activity</Button>
        <Button type="button" variant="ghost" className="chat-nav-item chat-tasks-nav justify-between" aria-current={showTasks ? "page" : undefined} onClick={() => { setShowTasks(true); setPane(undefined); setNav(false); setRenaming(false); setCreating(false); }}>Open tasks {showTasks && openCount !== undefined && <code>{openCount}</code>}</Button>
        <div className="chat-channel-heading"><h2>Channels</h2>
          {inviteSource && <Button ref={createButton} type="button" variant="ghost" size="icon-sm"
            aria-label="New channel" aria-expanded={creating} title="New channel" onClick={() => { setCreating(!creating); setNav(false); }}>+</Button>}
        </div>
        <nav aria-label="Channels">{channels.map(item => {
          const unread = (item.unread ?? 0) > (seen[item.id] ?? 0);
          return <Button type="button" variant="ghost" className="chat-nav-item chat-channel justify-between" key={item.id}
            aria-current={item.id === selected?.id ? "page" : undefined} data-unread={unread}
            aria-label={unread ? `${channelTitle(item.id)}, unread messages` : undefined}
            onClick={() => select(item.id)} title={channelTitle(item.id)}>
            <code>{channelTitle(item.id)}</code>
          </Button>;
        })}</nav>
        {Boolean(channel?.peers.length) && <><h2>Direct messages</h2><nav aria-label="Direct messages">
          {channel?.peers.map(person => <Button type="button" variant="ghost" className="chat-nav-item justify-start" key={person.id} aria-current={!activity && !showTasks && peer?.id === person.id ? "page" : undefined}
            onClick={() => select(channel.source ?? channel.id, person.id)}><span className="chat-dm-name">{name(person.id)}</span></Button>)}
        </nav></>}
      </div>
      {device && <div className="chat-device" title={device}>This device <code>{short(device)}</code></div>}
    </aside>
    {creating && inviteSource ? <section className="chat-main" aria-label="Create channel">
      <header className="chat-heading"><h1>Create channel</h1></header>
      <CreateChannel source={inviteSource} key={inviteSource.id} close={() => {
        setCreating(false);
        if (window.matchMedia("(max-width: 820px)").matches) setNav(true);
        requestAnimationFrame(() => createButton.current?.focus());
      }} save={async (name, peers, nonce) => {
        const created = await api<{ id: string }>("chat_create", { source: inviteSource.id, name, peers, nonce });
        select(created.id);
        setOverviewRevision(version => version + 1);
      }} />
    </section> : <section className="chat-main" aria-label={heading}>
      <header className="chat-heading"><div className="chat-heading-group"><h1>{heading}</h1>
        {activity && !showTasks && channels.length > 0 && <span className="chat-heading-caption">Across {channels.length} {channels.length === 1 ? "channel" : "channels"}</span>}
      </div>
        {!activity && !showTasks && peer && timeline?.working && <span role="status" className="chat-working">Working</span>}
        {selected && <div className="chat-channel-controls">
          <ChannelResponder key={`${selected.id}/${selected.responder ?? ""}`} channel={selected} name={name} save={async responder => {
            await api("chat_set_responder", { channel: selected.id, responder });
            setOverviewRevision(version => version + 1);
          }} />
          <Button ref={renameButton} type="button" variant="outline" aria-expanded={renaming}
            onClick={() => setRenaming(!renaming)}>Rename</Button>
        </div>}
      </header>
      {selected && renaming && <RenameChannel key={selected.id} name={selected.name}
        save={async value => {
          await api("chat_rename", { channel: selected.id, name: value });
          setOverviewRevision(version => version + 1);
        }}
        close={() => { setRenaming(false); renameButton.current?.focus(); }} />}
      {overview?.error && <p className="chat-error" role="alert">{overview.error}</p>}
      {showTasks ? <div className="chat-stream">
        {tasks?.error && <p className="chat-error" role="alert">{tasks.error}</p>}
        {tasks?.data ? (openCount ? tasks.data.channels.map(group => group.tasks.length > 0 && <section className="chat-task-group" key={group.channel}>
          <h2>{channelTitle(group.channel)}</h2>
          {group.tasks.map(item => <Button type="button" variant="outline" className="chat-task-row h-auto min-w-0 justify-between whitespace-normal text-left" key={item.task} onClick={() => setPane({ kind: "task", id: item.task, channel: group.channel })}>
            <span>{item.text}</span> <TaskStatus task={item} />
          </Button>)}
        </section>) : <p className="chat-empty">No open tasks.</p>) : !tasks?.error && <p className="chat-empty">Loading open tasks…</p>}
      </div> : !channel ? <div className="chat-stream"><p className="chat-empty">{!overview?.data ? "Loading conversations…" : overview.data.enrolled ? "Join or create a channel to start chatting." : "Enroll this device to open your channels."}</p>
        {overview?.data && <a className="chat-inline-link" href="/?tools=1">Open device tools</a>}
      </div> : <>
        <div className="chat-stream" aria-label="Messages" onScroll={event => {
          const list = event.currentTarget;
          stick.current = list.scrollHeight - list.scrollTop - list.clientHeight < 80;
          setAtLatest(stick.current);
        }}>
          {timeline?.error && <p className="chat-error" role="alert">{timeline.error}</p>}
          {timeline?.gap && <p className="chat-empty">Some older messages have expired.</p>}
          {!messages.length && !timeline?.error && <p className="chat-empty">{timeline ? "No messages yet." : "Loading messages…"}</p>}
          {messages.map(message => <article className="chat-message" data-agent={message.role === "agent"} data-own={!activity && !message.integration && message.role !== "task_update" && message.sender === device} key={message.cursor}>
            {activity && <span className="chat-actor" aria-hidden="true">{Array.from(author(message))[0]?.toUpperCase()}</span>}
            <header><strong>{author(message)}</strong>{activity && <Button type="button" variant="ghost" size="xs" className="chat-context" onClick={() => select(message.channel)}>{channelTitle(message.channel)}</Button>}<time>{time(message.time)}</time></header>
            <Text text={message.text} />
            {activityFor(message) || (message.responder && <span className="chat-meta">Asked {name(message.responder)}{message.responder !== device && !channels.find(item => item.id === message.channel)?.peers.some(peer => peer.id === message.responder && peer.can_respond) ? " · Unavailable" : ""}</span>)}
            <Button type="button" variant="ghost" size="xs" className="chat-thread-link px-0" onClick={() => open(message)}>{message.role === "task" || message.role === "task_update" ? "Open task" : "Open thread"}</Button>
          </article>)}
          <div ref={end} />
        </div>
        {activity && <label className="chat-channel-picker">Post to <select value={channel.id} onChange={event => setChannel(event.target.value)}>{channels.map(item => <option value={item.id} key={item.id}>{channelTitle(item.id)}</option>)}</select></label>}
        <Composer key={`${channel.id}/${activity ? "activity" : peer?.id ?? ""}`} destination={destination} api={api} taskChannel={peer ? undefined : channel} planCreated={id => setPane({ kind: "task", id, channel: channel.id })} send={async (text, createTask) => {
          if (createTask) {
            const result = await api<{ task: string }>("create_task", { channel: channel.id, text, ...createTask });
            setPane({ kind: "task", id: result.task, channel: channel.id });
          } else {
            await api("chat_send", { channel: channel.id, peer: peer?.id, text });
            stick.current = true;
          }
        }} />
      </>}
    </section>}
    {!creating && pane && <aside className="chat-pane" aria-label={pane.kind === "task" ? "Task thread" : "Message thread"}>
      <header><div className="chat-heading-group"><h2>{pane.kind === "task" ? "Task thread" : "Thread"}</h2>
        {pane.kind === "task" || !pane.peer ? <span className="chat-heading-caption">{channelTitle(pane.kind === "task" ? pane.channel : pane.root.channel)}</span> : null}
      </div><Button type="button" variant="outline" onClick={() => setPane(undefined)}>Close</Button></header>
      <div className="chat-pane-body">
        {pane.kind === "message" && <MessagePlans key={`${pane.root.channel}/${pane.peer ?? ""}/${pane.root.message}`} api={api} pane={pane} latest={latest} name={name} />}
        {pane.kind === "task" ? task ? <>
          <div className="chat-task-meta"><TaskStatus task={task} /><span>Opened by {name(task.owner)}</span>{task.pickup && <span>{task.pickup === "any" ? "Any enabled agent" : `Assigned to ${name(task.pickup)}`}</span>}</div>
          {!!task.labels?.length && <div className="chat-task-options">{task.labels.map(label => <Badge variant="outline" key={label}>{label}</Badge>)}</div>}
          <Text text={task.text} />
          {!!task.needs?.length && <div className="chat-task-options"><span>{task.waiting_for?.length ? "Waiting for" : "Depends on"}</span>{(task.waiting_for?.length ? task.waiting_for : task.needs).map(id => <Button key={id} type="button" variant="outline" size="sm" onClick={() => setPane({ ...pane, id })}>Task {short(id)}</Button>)}</div>}
          {task.owner === device && task.state.status !== "completed" && task.state.status !== "cancelled" && <TaskControls key={`${task.task}/${task.pickup}`} api={api} channel={pane.channel} task={task} peers={channels.find(channel => channel.id === pane.channel)?.peers ?? []} />}
          {!!task.claim_after && <p className="chat-meta">Previous lease expires at {time(task.claim_after)}</p>}
          {task.state.status === "claimed" && !task.ready && <p className="chat-meta">{name(task.state.holder)} · Lease until {time(task.state.expires_at)}</p>}
          {task.updates.map(update => <article className="chat-update" key={update.request}>
            <strong>{name(update.actor)}</strong> <span>{({ claim: "claimed", renew: "renewed the lease", progress: "posted progress", complete: "completed", fail: "failed", retry: "reopened", hold: "held", resume: "resumed", reassign: "reassigned", cancel: "cancelled" } as Record<string, string>)[update.action]}</span>
            {update.text && <Text text={update.text} />}
          </article>)}
        </> : <p className={thread?.error ? "chat-error" : "chat-empty"}>{thread?.error ?? "Opening task…"}</p> :
          replies.length ? replies.map(message => <article className="chat-update" key={message.cursor}>
            <strong>{author(message)}</strong> <time>{time(message.time)}</time>
            {message.attachment ? <ThreadAttachment file={message.attachment} channel={message.channel} peer={pane.peer} cursor={message.cursor} message={message.message} /> : <Text text={message.text} />}
            {activityFor(message)}
          </article>) : <p className="chat-empty">No recent messages in this thread.</p>}
      </div>
      {pane.kind === "message" && <Composer key={pane.root.message} destination="thread" api={api} reply attachment={{ channel: pane.root.channel, peer: pane.peer, cursor: pane.root.cursor, message: pane.root.message }} send={async text => {
        await api("chat_reply", { channel: pane.root.channel, peer: pane.peer, cursor: pane.root.cursor, parent: pane.root.message, text });
      }} />}
    </aside>}
  </main>;
}

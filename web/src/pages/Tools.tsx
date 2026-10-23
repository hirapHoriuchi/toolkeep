import { useEffect, useRef, useState } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import { api, type Tool } from "../api";
import { t } from "../i18n";
import { ErrorText, Modal, Page } from "../ui";

const pageSize = 500;

/** useToolSearch loads the whole matching catalog page by page as the query changes. */
export function useToolSearch(query: string) {
  const [items, setItems] = useState<Tool[]>([]);
  const [total, setTotal] = useState(0);
  const [error, setError] = useState("");
  useEffect(() => {
    let live = true;
    const timer = setTimeout(async () => {
      try {
        const all: Tool[] = [];
        for (let offset = 0; ; offset += pageSize) {
          const page = await api.tools(query, "", offset, pageSize);
          if (!live) return;
          all.push(...page.items);
          setTotal(page.total);
          if (all.length >= page.total || page.items.length === 0) break;
        }
        setItems(all);
        setError("");
      } catch (e) {
        if (live) setError((e as Error).message);
      }
    }, 200);
    return () => {
      live = false;
      clearTimeout(timer);
    };
  }, [query]);
  return { items, total, error };
}

/** ToolList renders any number of tools in a virtual scroller. */
export function ToolList({ tools, onPick, pickLabel }: { tools: Tool[]; onPick: (t: Tool) => void; pickLabel: string }) {
  const parent = useRef<HTMLDivElement>(null);
  const v = useVirtualizer({ count: tools.length, getScrollElement: () => parent.current, estimateSize: () => 56, overscan: 12 });
  return (
    <div ref={parent} className="scroller">
      <div style={{ height: v.getTotalSize(), position: "relative" }}>
        {v.getVirtualItems().map((row) => {
          const tool = tools[row.index];
          return (
            <div key={row.key} className="tool-row" style={{ transform: `translateY(${row.start}px)` }}>
              <div className="tool-text">
                <span className="mono">
                  {tool.server}/{tool.name}
                </span>
                <span className="muted small ellipsis">{tool.title || tool.description}</span>
              </div>
              <button className="secondary" onClick={() => onPick(tool)}>
                {pickLabel}
              </button>
            </div>
          );
        })}
      </div>
    </div>
  );
}

export function Tools() {
  const [query, setQuery] = useState("");
  const { items, total, error } = useToolSearch(query);
  const [selected, setSelected] = useState<Tool | null>(null);
  return (
    <Page title={t("nav_tools")}>
      <input className="search" placeholder={t("search")} value={query} onChange={(e) => setQuery(e.target.value)} autoFocus />
      <p className="muted small">
        {total} {t("matches")}
      </p>
      <ErrorText error={error} />
      <ToolList tools={items} onPick={setSelected} pickLabel={t("whoCanUse")} />
      {selected && <WhoCanUse tool={selected} onClose={() => setSelected(null)} />}
    </Page>
  );
}

function WhoCanUse({ tool, onClose }: { tool: Tool; onClose: () => void }) {
  const [rows, setRows] = useState<{ id: string; email: string; allowedBy: string[] | null }[] | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    api.toolAccess(tool.server, tool.name).then(setRows, (e: Error) => setError(e.message));
  }, [tool]);
  return (
    <Modal title={`${t("whoCanUse")}: ${tool.server}/${tool.name}`} onClose={onClose}>
      <p className="muted">{tool.description}</p>
      <ErrorText error={error} />
      {!rows ? (
        <p>{t("loading")}</p>
      ) : rows.length === 0 ? (
        <p className="muted">{t("none")}</p>
      ) : (
        <ul className="plain">
          {rows.map((r) => (
            <li key={r.id}>
              {r.email} <span className="muted small">← {(r.allowedBy ?? []).join(", ")}</span>
            </li>
          ))}
        </ul>
      )}
    </Modal>
  );
}

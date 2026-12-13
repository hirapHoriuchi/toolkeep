import { useState } from "react";
import { api, type Toolset } from "../api";
import { t } from "../i18n";
import { ErrorText, Field, Modal, Page, confirmDelete, confirmDiscard, lines, run, useLoad } from "../ui";
import { ToolList, useToolSearch } from "./Tools";

export function Toolsets() {
  const { data, error, reload } = useLoad(api.toolsets);
  const [editing, setEditing] = useState<Toolset | "new" | null>(null);
  const [err, setErr] = useState("");
  return (
    <Page title={t("nav_toolsets")} actions={<button onClick={() => setEditing("new")}>{t("add")}</button>}>
      <ErrorText error={error || err} />
      {!data ? (
        <p>{t("loading")}</p>
      ) : data.length === 0 ? (
        <p className="muted">{t("none")}</p>
      ) : (
        <table>
          <thead>
            <tr>
              <th>{t("name")}</th>
              <th>{t("items")}</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {data.map((ts) => (
              <tr key={ts.ID}>
                <td>
                  <strong>{ts.Name}</strong>
                  <div className="muted small">{ts.Description}</div>
                </td>
                <td className="mono small">{ts.Items.join(", ")}</td>
                <td className="actions">
                  <button className="secondary" onClick={() => setEditing(ts)}>
                    {t("edit")}
                  </button>
                  <button
                    className="danger"
                    onClick={async () => (await confirmDelete(ts.Name, t("toolsetDeleteImpact"))) && (await run(() => api.deleteToolset(ts.ID), setErr)) && reload()}
                  >
                    {t("delete")}
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {editing && (
        <ToolsetForm
          toolset={editing === "new" ? undefined : editing}
          onClose={() => setEditing(null)}
          onSaved={() => {
            setEditing(null);
            reload();
          }}
        />
      )}
    </Page>
  );
}

function ToolsetForm({ toolset, onClose, onSaved }: { toolset?: Toolset; onClose: () => void; onSaved: () => void }) {
  const [name, setName] = useState(toolset?.Name ?? "");
  const [description, setDescription] = useState(toolset?.Description ?? "");
  const [items, setItems] = useState((toolset?.Items ?? []).join("\n"));
  const [query, setQuery] = useState("");
  const { items: found } = useToolSearch(query);
  const [err, setErr] = useState("");
  const add = (pattern: string) => {
    const now = lines(items);
    if (!now.includes(pattern)) setItems([...now, pattern].join("\n"));
  };
  const dirty = name !== (toolset?.Name ?? "") || description !== (toolset?.Description ?? "") || lines(items).join() !== (toolset?.Items ?? []).join();
  return (
    <Modal title={toolset ? `${t("edit")}: ${toolset.Name}` : t("add")} onClose={onClose} dirty={dirty}>
      <ErrorText error={err} />
      <Field label={t("name")}>
        <input value={name} onChange={(e) => setName(e.target.value)} />
      </Field>
      <Field label={t("description")}>
        <input value={description} onChange={(e) => setDescription(e.target.value)} />
      </Field>
      <Field label={t("items")}>
        <textarea rows={5} className="mono" value={items} onChange={(e) => setItems(e.target.value)} placeholder={"wiki/*\nwiki/get_*"} />
      </Field>
      <details>
        <summary>{t("pickTools")}</summary>
        <input className="search" placeholder={t("search")} value={query} onChange={(e) => setQuery(e.target.value)} />
        <ToolList tools={found} onPick={(tool) => add(`${tool.server}/${tool.name}`)} pickLabel={t("addPattern")} />
      </details>
      <div className="buttons">
        <button
          onClick={async () =>
            (await run(() => api.saveToolset(toolset?.ID ?? "", { name, description, items: lines(items) }), setErr)) && onSaved()
          }
        >
          {t("save")}
        </button>
        <button className="secondary" onClick={async () => (await confirmDiscard(dirty)) && onClose()}>
          {t("cancel")}
        </button>
      </div>
    </Modal>
  );
}

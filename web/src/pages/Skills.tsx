import { api } from "../api";
import { t } from "../i18n";
import { ErrorText, Page, useLoad } from "../ui";

// Skills lists the Agent Skills served from the skills directory. Grant one by adding
// its item to a tool set, or with skill:Use on it in a policy.
export function Skills() {
  const { data, error } = useLoad(api.skills);
  return (
    <Page title={t("nav_skills")}>
      <p className="muted">{t("skillsHelp")}</p>
      <ErrorText error={error} />
      {!data ? (
        <p>{t("loading")}</p>
      ) : data.length === 0 ? (
        <p className="muted">{t("none")}</p>
      ) : (
        <table>
          <thead>
            <tr>
              <th>{t("name")}</th>
              <th>{t("skillItem")}</th>
              <th>{t("skillFiles")}</th>
            </tr>
          </thead>
          <tbody>
            {data.map((s) => (
              <tr key={s.name}>
                <td>
                  <strong>{s.name}</strong>
                  <div className="muted small">{s.description}</div>
                </td>
                <td className="mono small">{s.item}</td>
                <td className="mono small">{s.files.join(", ")}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Page>
  );
}

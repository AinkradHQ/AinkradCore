//! A session's repos and where each stands (2026-12-01): `GET /agent-sessions/{id}/git` asks the
//! session's runner (`agent.git`), which holds the repos; the Core's workspace copy has no `.git`.

use super::*;
use crate::api::v1::agents::types::{AgentRepoState, AgentRepos};
use ainkrad_proto::v2::{AgentGit, OP_AGENT_GIT};

#[utoipa::path(get, path = "/api/v1/agent-sessions/{id}/git",
    operation_id = "listAgentSessionRepos", tag = "agents",
    params(("id" = String, Path, description = "The session's id, `as_…`")),
    responses((status = 200, description = "Each git repo of the session's folder on its runner, \
        by `dir`: the folder itself (`dir` empty) when it is one repo, else every repo directly \
        inside it (a project session's repos side by side), at most 64. Each has its branch, its \
        upstream and how far ahead and behind it is, and how many tracked files are changed and \
        untracked files are new; `unreadable` when the runner would not read it safely. Read like \
        the transcript. 409 `session_folder_unknown`, `session_folder_gone`, \
        `unsupported_command` (a runner too old), `runner_offline`", body = AgentRepos)))]
pub async fn repos(
    State(app): State<App>,
    Extension(me): Extension<Caller>,
    Path(id): Path<String>,
) -> ApiResult<AgentRepos> {
    let s = one(&app, &me, &id).await?;
    owns_secrets(&s, &me)?;
    if s.owner_module.is_some() && !me.device.scopes.iter().any(|x| x == "admin") {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden_scope",
            "a module's session folder requires the admin scope",
        ));
    }
    session_folder(s.workspace.is_some(), &s.state, s.folder.as_deref())?;
    if !agents::offers(&app, &s.runner, OP_AGENT_GIT) {
        return Err(unsupported("read a session's repos"));
    }
    let cmd = Command::AgentGit(AgentGit {
        session: s.id.clone(),
    });
    let Reply::AgentGit(got) = call(&app, &s, cmd, None).await? else {
        return Err(wrong_op());
    };
    Ok(Json(AgentRepos {
        repos: got
            .repos
            .into_iter()
            .map(|r| AgentRepoState {
                dir: r.dir,
                branch: r.branch,
                upstream: r.upstream,
                ahead: r.ahead,
                behind: r.behind,
                changed: r.changed,
                untracked: r.untracked,
                unreadable: r.unreadable,
            })
            .collect(),
    }))
}

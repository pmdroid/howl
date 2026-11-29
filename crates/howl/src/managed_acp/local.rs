use agent_client_protocol::v1::schema::{
    PermissionOptionKind, RequestPermissionOutcome, RequestPermissionRequest,
    SelectedPermissionOutcome, SessionConfigId, SessionConfigKind, SessionConfigOption,
    SessionConfigOptionCategory, SessionConfigSelectOptions, SessionConfigValueId, SessionId,
    SetSessionConfigOptionRequest,
};
use tokio::{
    sync::{mpsc, oneshot, watch},
    time::timeout,
};

use super::{Agent, ConnectionTo, Error, Result, call};

#[derive(Clone)]
pub struct LocalControls {
    pub models: watch::Sender<Option<Models>>,
    pub permissions: mpsc::Sender<Approval>,
    pub preferred_model: Option<String>,
}

#[derive(Clone)]
pub struct Models {
    id: SessionConfigId,
    pub current: String,
    pub choices: Vec<(String, String)>,
}

pub struct Approval {
    pub title: String,
    pub decision: oneshot::Sender<bool>,
}

fn models(options: Vec<SessionConfigOption>) -> Option<Models> {
    let option = options.into_iter().find(|option| {
        option.category == Some(SessionConfigOptionCategory::Model) || &*option.id.0 == "model"
    })?;
    let SessionConfigKind::Select(selection) = option.kind else {
        return None;
    };
    let choices = match selection.options {
        SessionConfigSelectOptions::Ungrouped(options) => options,
        SessionConfigSelectOptions::Grouped(groups) => {
            groups.into_iter().flat_map(|group| group.options).collect()
        }
        _ => return None,
    };
    Some(Models {
        id: option.id,
        current: selection.current_value.0.to_string(),
        choices: choices
            .into_iter()
            .map(|option| (option.value.0.to_string(), option.name))
            .collect(),
    })
}

impl LocalControls {
    pub(super) fn update(&self, options: Vec<SessionConfigOption>) {
        self.models.send_replace(models(options));
    }

    pub(super) async fn select(
        &self,
        connection: &ConnectionTo<Agent>,
        session: &SessionId,
        value: String,
    ) -> Result<()> {
        let current = self
            .models
            .borrow()
            .clone()
            .ok_or(Error::Unsupported("model selection"))?;
        if !current.choices.iter().any(|(id, _)| *id == value) {
            return Err(Error::Unsupported("the selected model"));
        }
        let result = call(connection.send_request(SetSessionConfigOptionRequest::new(
            session.clone(),
            current.id,
            SessionConfigValueId::new(value),
        )))
        .await?;
        self.update(result.config_options);
        Ok(())
    }

    pub(super) async fn approve(
        &self,
        request: &RequestPermissionRequest,
    ) -> RequestPermissionOutcome {
        let Some(allow) = request
            .options
            .iter()
            .find(|option| option.kind == PermissionOptionKind::AllowOnce)
        else {
            return RequestPermissionOutcome::Cancelled;
        };
        let (decision, response) = oneshot::channel();
        let title = request
            .tool_call
            .fields
            .title
            .clone()
            .unwrap_or_else(|| "Agent tool request".into());
        let approved = self
            .permissions
            .try_send(Approval { title, decision })
            .is_ok()
            && timeout(std::time::Duration::from_secs(120), response)
                .await
                .is_ok_and(|result| result == Ok(true));
        let option = if approved {
            Some(allow)
        } else {
            request
                .options
                .iter()
                .find(|option| option.kind == PermissionOptionKind::RejectOnce)
        };
        option.map_or(RequestPermissionOutcome::Cancelled, |option| {
            RequestPermissionOutcome::Selected(SelectedPermissionOutcome::new(
                option.option_id.clone(),
            ))
        })
    }
}

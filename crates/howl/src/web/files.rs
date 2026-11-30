use std::{io, sync::Arc};

use axum::{
    Json,
    body::to_bytes,
    extract::{Query, Request, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use serde_json::json;

use crate::{attachments::LIMIT, interaction::LocalInteraction};

use super::{
    Web,
    api::{error_response, id},
};

#[derive(Deserialize)]
pub(super) struct Address {
    channel: String,
    peer: Option<String>,
    cursor: u64,
    message: String,
}

#[derive(Deserialize)]
pub(super) struct Upload {
    channel: String,
    peer: Option<String>,
    cursor: u64,
    message: String,
    name: String,
}

pub(super) async fn upload(
    State(web): State<Arc<Web>>,
    Query(input): Query<Upload>,
    request: Request,
) -> Response {
    let Ok(_permit) = web.files.acquire().await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Ok(bytes) = to_bytes(request.into_body(), LIMIT).await else {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({"error": "Attachments can be up to 25 MB."})),
        )
            .into_response();
    };
    let result = async {
        LocalInteraction::new(&web.directory)
            .attach(
                id(&input.channel)?,
                input.peer.as_deref().map(id).transpose()?,
                input.cursor,
                id(&input.message)?,
                input.name,
                &bytes,
            )
            .await
    }
    .await;
    match result {
        Ok(receipt) => Json(receipt).into_response(),
        Err(error) => error_response(error),
    }
}

pub(super) async fn read(State(web): State<Arc<Web>>, Json(address): Json<Address>) -> Response {
    let Ok(_permit) = web.files.acquire().await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let state = web.directory.clone();
    let result = tokio::task::spawn_blocking(move || {
        LocalInteraction::new(&state).attachment(
            id(&address.channel)?,
            address.peer.as_deref().map(id).transpose()?,
            address.cursor,
            id(&address.message)?,
        )
    })
    .await
    .map_err(io::Error::other)
    .and_then(|result| result);
    match result {
        Ok(Some(bytes)) => (
            [
                (header::CONTENT_TYPE, "application/octet-stream"),
                (header::CONTENT_DISPOSITION, "attachment"),
            ],
            bytes,
        )
            .into_response(),
        Ok(None) => StatusCode::ACCEPTED.into_response(),
        Err(error) => error_response(error),
    }
}

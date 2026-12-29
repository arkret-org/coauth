// Copyright 2026 Arkret Team
//
// SPDX-License-Identifier: Apache-2.0

//! Methods to interact with OpenID Connect and OAuth endpoints.

pub mod authorization_code;
pub mod discovery;
pub mod jose;
pub mod token;
pub mod userinfo;

// coauth-specific request modules for social login providers.
pub mod dingtalk;
pub mod feishu;
pub mod qq_connect;
pub mod wechat;
pub mod wecom;

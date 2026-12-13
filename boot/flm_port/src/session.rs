//! Stateful multi-turn KV-cache `SessionState` manager, checkpoint chat-template formatter,
//! and incremental chunked token streamer with mid-reply cancellation for `HR-Chat`.

use std::{
    path::PathBuf,
    sync::{Arc, atomic::Ordering},
};

use flm_engine::{
    ComputeDevice, Engine, SamplingOptions, SessionState, decode_step, sampling::InlineSamplingPlan,
};
use flm_tokenizer::{ChatMessage, ChatRole, ChatTemplate, Utf8StreamDecoder};

struct PrefillDeltaPlan {
    delta_tokens: Vec<u32>,
    kv_cached_tokens: usize,
}

struct ActiveStream {
    logits: Vec<f32>,
    remaining_tokens: usize,
    options: SamplingOptions,
    eos_id: u32,
    turn_close_id: Option<u32>,
    is_first: bool,
    raw_mode: bool,
    kv_cached_tokens: usize,
    generated_ids: Vec<u32>,
    stream_decoder: Utf8StreamDecoder,
}

/// Strongly-typed parameters for starting a new chat or raw generation turn.
#[derive(Debug, Clone)]
pub struct TurnStartParams<'a> {
    pub prompt: &'a str,
    pub max_tokens: usize,
    pub greedy: bool,
    pub raw: bool,
}

/// Result of advancing or cancelling an active incremental generation stream.
#[derive(Debug, Clone)]
pub struct StreamStepOutcome {
    pub delta: String,
    pub full_text: String,
    pub done: bool,
    pub cancelled: bool,
    pub turn: u64,
    pub kv_cached_tokens: usize,
}

/// Persistent loaded [`Engine`] + reusable [`SessionState`] KV cache across multi-turn chats.
pub struct ManagedChatSession {
    pub model_dir: PathBuf,
    engine: Engine,
    session: SessionState,
    chat_template: Option<ChatTemplate>,
    turn_close_id: Option<u32>,
    messages: Vec<ChatMessage>,
    pub turns: u64,
    active_stream: Option<ActiveStream>,
}

fn resolve_turn_close_id(engine: &Engine, tpl: &ChatTemplate) -> Option<u32> {
    let marker = tpl.style.turn_close_marker();
    let ids = match engine.tokenizer.encode(marker, false) {
        Ok(v) => v,
        Err(_encode_err) => return None,
    };
    if ids.len() == 1 { Some(ids[0]) } else { None }
}

impl ManagedChatSession {
    /// Loads `Engine`, initializes a reusable `SessionState` KV cache, and probes checkpoint chat templates.
    pub fn load(device: Arc<dyn ComputeDevice>, model_dir: PathBuf) -> Result<Self, String> {
        let engine =
            Engine::load(device, &model_dir).map_err(|e| format!("model load failed: {e}"))?;
        let session = engine
            .create_session()
            .map_err(|e| format!("session init failed: {e}"))?;
        let chat_template = match ChatTemplate::for_model_dir(&model_dir) {
            Ok(tpl) => match tpl
                .style
                .validate_turn_close_in_tokenizer(engine.tokenizer.as_ref())
            {
                Ok(()) => Some(tpl),
                Err(_missing_special_tok) => None,
            },
            Err(_unknown_tpl) => None,
        };
        let turn_close_id = chat_template
            .as_ref()
            .and_then(|tpl| resolve_turn_close_id(&engine, tpl));
        Ok(Self {
            model_dir,
            engine,
            session,
            chat_template,
            turn_close_id,
            messages: Vec::new(),
            turns: 0,
            active_stream: None,
        })
    }

    /// Number of tokens currently resident in the active `SessionState` KV cache.
    #[must_use]
    pub fn kv_token_count(&self) -> usize {
        self.session.token_history.len()
    }

    /// Whether an incremental token stream is currently in progress.
    #[must_use]
    pub fn is_streaming(&self) -> bool {
        self.active_stream.is_some()
    }

    /// Resets the conversation transcript and rewinds the `SessionState` KV cache to position 0.
    pub fn reset(&mut self) -> Result<(), String> {
        self.active_stream = None;
        self.messages.clear();
        self.turns = 0;
        if !self.session.token_history.is_empty() {
            self.engine
                .reset_session_and_residency_to_template(&mut self.session)
                .map_err(|e| format!("session reset failed: {e}"))?;
        }
        Ok(())
    }

    fn plan_chat_prefill(&mut self, prompt: &str, raw: bool) -> Result<PrefillDeltaPlan, String> {
        if raw {
            self.messages.clear();
            if !self.session.token_history.is_empty() {
                self.engine
                    .reset_session_and_residency_to_template(&mut self.session)
                    .map_err(|e| format!("session reset failed: {e}"))?;
            }
            let tokens = self
                .engine
                .tokenizer
                .encode(prompt, true)
                .map_err(|e| format!("tokenize failed: {e}"))?;
            return Ok(PrefillDeltaPlan {
                delta_tokens: tokens,
                kv_cached_tokens: 0,
            });
        }

        self.messages.push(ChatMessage::new(ChatRole::User, prompt));
        let existing_len = self.session.token_history.len();

        if let Some(ref tpl) = self.chat_template {
            let rendered = tpl
                .render_via_md_tmpl(&self.messages, &[], true)
                .map_err(|e| format!("chat template render failed: {e}"))?;
            let full_tokens = self
                .engine
                .tokenizer
                .encode(&rendered, true)
                .map_err(|e| format!("tokenize failed: {e}"))?;
            let common = self
                .session
                .token_history
                .iter()
                .zip(&full_tokens)
                .take_while(|(a, b)| a == b)
                .count();
            if common == existing_len && full_tokens.len() > existing_len {
                return Ok(PrefillDeltaPlan {
                    delta_tokens: full_tokens[existing_len..].to_vec(),
                    kv_cached_tokens: existing_len,
                });
            }
            if existing_len > 0 {
                self.engine
                    .reset_session_and_residency_to_template(&mut self.session)
                    .map_err(|e| format!("session reset failed: {e}"))?;
            }
            return Ok(PrefillDeltaPlan {
                delta_tokens: full_tokens,
                kv_cached_tokens: 0,
            });
        }

        let segment = if existing_len == 0 {
            format!("User: {prompt}\nAssistant:")
        } else {
            format!("\nUser: {prompt}\nAssistant:")
        };
        let seg_tokens = self
            .engine
            .tokenizer
            .encode(&segment, existing_len == 0)
            .map_err(|e| format!("tokenize failed: {e}"))?;
        Ok(PrefillDeltaPlan {
            delta_tokens: seg_tokens,
            kv_cached_tokens: existing_len,
        })
    }

    /// Prefills a new turn into the persistent `SessionState` KV cache and prepares streaming decode.
    pub fn start_turn(&mut self, params: TurnStartParams<'_>) -> Result<usize, String> {
        if self.active_stream.is_some() {
            let _cancelled = self.cancel_stream();
        }
        let plan = self.plan_chat_prefill(params.prompt, params.raw)?;
        if plan.delta_tokens.is_empty() {
            return Err("prompt produced zero tokens".to_owned());
        }
        let eos_id = self
            .engine
            .eos_token_id()
            .map_err(|e| format!("missing EOS token: {e}"))?;

        let mut logits = vec![0.0f32; self.engine.model.config.vocab_size];
        let options = SamplingOptions::from_generation_config(
            &self.engine.default_gen_config,
            None,
            params.greedy,
        )
        .with_resolved_seed();
        let first_step = options.for_step(true, self.engine.first_token_greedy());
        let steady_step = options.for_step(false, self.engine.first_token_greedy());
        self.session.set_sampling_options(first_step);
        self.session.set_cpu_logits_required(true);

        self.engine
            .prefill(&plan.delta_tokens, &mut self.session, None, &mut logits)
            .map_err(|e| format!("prefill failed: {e}"))?;
        self.session
            .set_cpu_logits_required(InlineSamplingPlan::requires_host_logits(&steady_step));

        let cached = plan.kv_cached_tokens;
        self.active_stream = Some(ActiveStream {
            logits,
            remaining_tokens: params.max_tokens.max(1),
            options,
            eos_id,
            turn_close_id: self.turn_close_id,
            is_first: true,
            raw_mode: params.raw,
            kv_cached_tokens: cached,
            generated_ids: Vec::with_capacity(params.max_tokens.min(128)),
            stream_decoder: Utf8StreamDecoder::new(),
        });
        Ok(cached)
    }

    /// Advances the active stream by up to `max_step_tokens` tokens, finalizing the turn on EOS or budget exhaustion.
    pub fn step_stream(
        &mut self,
        max_step_tokens: usize,
        bump_turn_fn: unsafe extern "C" fn(i64, i64) -> i64,
    ) -> Result<StreamStepOutcome, String> {
        let Some(mut stream) = self.active_stream.take() else {
            return Err("no active generation stream".to_owned());
        };
        let budget = max_step_tokens.max(1);
        let mut delta = String::new();
        let mut hit_stop = false;

        for _ in 0..budget {
            if stream.remaining_tokens == 0 {
                hit_stop = true;
                break;
            }
            let step_opts = stream
                .options
                .for_step(stream.is_first, self.engine.first_token_greedy());
            let needs_cpu = InlineSamplingPlan::requires_host_logits(&step_opts);
            if needs_cpu && let Some(ref gpu) = self.session.gpu_state {
                gpu.cpu_logits_required.store(true, Ordering::Relaxed);
                if gpu.last_fast_logits_ptr.load(Ordering::Relaxed) != 0 {
                    gpu.out_logits_buf
                        .read_into(&mut stream.logits)
                        .map_err(|e| format!("failed reading GPU logits: {e}"))?;
                    gpu.last_fast_logits_ptr.store(0, Ordering::Relaxed);
                }
            }
            let token = match self.session.sample_token_step_with_workspace(
                &mut stream.logits,
                &self.session.token_history,
                &step_opts,
                None,
                None,
            ) {
                Ok(t) => t,
                Err(err) => {
                    self.session.handle_nan_poisoning();
                    return Err(format!("token sampling failed: {err}"));
                }
            };
            stream.is_first = false;
            stream.remaining_tokens -= 1;

            if token == stream.eos_id
                || self.engine.tokenizer.is_eos(token)
                || stream.turn_close_id == Some(token)
            {
                hit_stop = true;
                break;
            }

            stream.generated_ids.push(token);
            let tok_bytes = self
                .engine
                .tokenizer
                .decode_bytes(&[token], false)
                .map_err(|e| format!("token decode failed: {e}"))?;
            delta.push_str(&stream.stream_decoder.push_bytes(&tok_bytes));

            let next_opts = stream
                .options
                .for_step(false, self.engine.first_token_greedy());
            self.session
                .set_cpu_logits_required(InlineSamplingPlan::requires_host_logits(&next_opts));
            self.session.set_sampling_options(next_opts);
            if let Err(err) = decode_step(
                &self.engine.model,
                token,
                &mut self.session,
                &mut stream.logits,
            ) {
                self.session.handle_nan_poisoning();
                return Err(format!("decode_step failed: {err}"));
            }
            if !self.session.prerouter_staged_for_current_step() {
                self.session.stage_prerouter(&self.engine.model);
            }
            if stream.remaining_tokens == 0 {
                hit_stop = true;
                break;
            }
        }

        if hit_stop {
            let tail = stream.stream_decoder.finish();
            delta.push_str(&tail);
            let full_text = self
                .engine
                .tokenizer
                .decode(&stream.generated_ids, true)
                .map_err(|e| format!("final decode failed: {e}"))?;
            if !stream.raw_mode {
                self.messages
                    .push(ChatMessage::new(ChatRole::Assistant, full_text.clone()));
            }
            // SAFETY: `bump_turn_fn` links directly to compiled HR-Lang `hr_chat_bump_turn`.
            let next_turns = unsafe { bump_turn_fn(self.turns as i64, 1) };
            self.turns = next_turns.max(0) as u64;
            Ok(StreamStepOutcome {
                delta,
                full_text,
                done: true,
                cancelled: false,
                turn: self.turns,
                kv_cached_tokens: stream.kv_cached_tokens,
            })
        } else {
            let partial = match self.engine.tokenizer.decode(&stream.generated_ids, true) {
                Ok(s) => s,
                Err(partial_err) => {
                    eprintln!("hros-flm: partial stream decode error: {partial_err}");
                    String::new()
                }
            };
            let kv_cached_tokens = stream.kv_cached_tokens;
            self.active_stream = Some(stream);
            Ok(StreamStepOutcome {
                delta,
                full_text: partial,
                done: false,
                cancelled: false,
                turn: self.turns,
                kv_cached_tokens,
            })
        }
    }

    /// Cancels an active generation stream while keeping `messages` synchronized with `session.token_history`.
    pub fn cancel_stream(&mut self) -> StreamStepOutcome {
        let Some(mut stream) = self.active_stream.take() else {
            return StreamStepOutcome {
                delta: String::new(),
                full_text: String::new(),
                done: true,
                cancelled: true,
                turn: self.turns,
                kv_cached_tokens: self.kv_token_count(),
            };
        };
        let tail = stream.stream_decoder.finish();
        let full_text = match self.engine.tokenizer.decode(&stream.generated_ids, true) {
            Ok(s) => s,
            Err(_decode_err) => tail.clone(),
        };
        if !stream.raw_mode {
            self.messages
                .push(ChatMessage::new(ChatRole::Assistant, full_text.clone()));
        }
        StreamStepOutcome {
            delta: tail,
            full_text,
            done: true,
            cancelled: true,
            turn: self.turns,
            kv_cached_tokens: stream.kv_cached_tokens,
        }
    }
}

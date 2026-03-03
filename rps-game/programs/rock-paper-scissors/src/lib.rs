#![allow(unexpected_cfgs)]

use anchor_lang::prelude::*;
use inco_lightning::cpi::accounts::{Operation, Allow};
use inco_lightning::cpi::{e_rem, e_rand, e_eq, e_select, new_euint128, as_euint128, allow};
use inco_lightning::types::{Euint128, Ebool};
use inco_lightning::ID as INCO_LIGHTNING_ID;

declare_id!("7dMkDDd5UtB4MW9kPpvEtYvLdCjVkqBUW65m7WYH2AwK");

// ========== CONSTANTS ==========

/// Move encoding: 0 = Rock, 1 = Paper, 2 = Scissors
/// Outcome encoding: 0 = Player1 wins, 1 = Player2/CPU wins, 2 = Draw
const MOVE_COUNT: u128 = 3;

// ========== PROGRAM ==========

#[program]
pub mod rock_paper_scissors {
    use super::*;

    // ─────────────────────────────────────────────────────────────────────────
    // MULTIPLAYER
    // ─────────────────────────────────────────────────────────────────────────

    /// Create a new multiplayer game. Player 1 submits their encrypted move.
    /// remaining_accounts:
    ///   [0] allowance_account (mut)  – PDA([move_handle, player1])
    ///   [1] player1 address (readonly)
    pub fn create_game<'info>(
        ctx: Context<'_, '_, '_, 'info, CreateGame<'info>>,
        encrypted_move: Vec<u8>,
        input_type: u8,
    ) -> Result<()> {
        let game = &mut ctx.accounts.game;
        let inco = ctx.accounts.inco_lightning_program.to_account_info();
        let signer = ctx.accounts.player1.to_account_info();

        // Encrypt player1's move
        let cpi_ctx = CpiContext::new(inco.clone(), Operation { signer: signer.clone() });
        let move_handle: Euint128 = new_euint128(cpi_ctx, encrypted_move, input_type)?;

        game.player1 = ctx.accounts.player1.key();
        game.player2 = Pubkey::default();
        game.move1 = move_handle;
        game.move2 = move_handle; // placeholder, overwritten in join_game
        game.outcome = Outcome::Pending;
        game.is_single_player = false;
        game.player1_wins = 0;
        game.player2_wins = 0;

        // Grant player1 decryption access to their own move handle
        if ctx.remaining_accounts.len() >= 2 {
            call_allow_from_remaining(
                &inco,
                &signer,
                &ctx.accounts.system_program.to_account_info(),
                ctx.remaining_accounts,
                move_handle,
                game.player1,
                0,
            )?;
        }

        Ok(())
    }

    /// Player 2 joins an existing game and submits their encrypted move.
    /// Outcome is resolved fully on-chain using encrypted comparisons.
    /// remaining_accounts:
    ///   [0] allowance_account (mut) – PDA([outcome_handle, player1])
    ///   [1] player1 address (readonly)
    ///   [2] allowance_account (mut) – PDA([outcome_handle, player2])
    ///   [3] player2 address (readonly)
    ///   [4] allowance_account (mut) – PDA([move1_handle, player2])   ← p2 sees p1's move
    ///   [5] player2 address (readonly)
    ///   [6] allowance_account (mut) – PDA([move2_handle, player1])   ← p1 sees p2's move
    ///   [7] player1 address (readonly)
    pub fn join_game<'info>(
        ctx: Context<'_, '_, '_, 'info, JoinGame<'info>>,
        encrypted_move: Vec<u8>,
        input_type: u8,
    ) -> Result<()> {
        let game = &mut ctx.accounts.game;
        require!(game.player2 == Pubkey::default(), RpsError::GameAlreadyFull);
        require!(!game.is_single_player, RpsError::WrongGameMode);

        let inco = ctx.accounts.inco_lightning_program.to_account_info();
        let signer = ctx.accounts.player2.to_account_info();

        // Encrypt player2's move
        let cpi_ctx = CpiContext::new(inco.clone(), Operation { signer: signer.clone() });
        let move2: Euint128 = new_euint128(cpi_ctx, encrypted_move, input_type)?;

        game.player2 = ctx.accounts.player2.key();
        game.move2 = move2;

        // ── Determine winner (all encrypted) ──────────────────────────────

        let (outcome_handle, p1_wins_enc, p2_wins_enc) =
            compute_outcome(&inco, &signer, game.move1, move2)?;

        game.outcome_handle = outcome_handle;

        // Accumulate win counters (trivially encrypted u64 additions)
        let cpi_p1 = CpiContext::new(inco.clone(), Operation { signer: signer.clone() });
        let p1_enc_current = as_euint128(cpi_p1, game.player1_wins as u128)?;
        let cpi_p1b = CpiContext::new(inco.clone(), Operation { signer: signer.clone() });
        let new_p1_wins = inco_lightning::cpi::e_add(cpi_p1b, p1_enc_current, p1_wins_enc, 0)?;

        let cpi_p2 = CpiContext::new(inco.clone(), Operation { signer: signer.clone() });
        let p2_enc_current = as_euint128(cpi_p2, game.player2_wins as u128)?;
        let cpi_p2b = CpiContext::new(inco.clone(), Operation { signer: signer.clone() });
        let new_p2_wins = inco_lightning::cpi::e_add(cpi_p2b, p2_enc_current, p2_wins_enc, 0)?;

        game.p1_wins_handle = new_p1_wins;
        game.p2_wins_handle = new_p2_wins;
        game.outcome = Outcome::Resolved;

        let system_program = ctx.accounts.system_program.to_account_info();

        // Grant both players access to the outcome handle
        if ctx.remaining_accounts.len() >= 4 {
            call_allow_from_remaining(
                &inco, &signer, &system_program, ctx.remaining_accounts,
                outcome_handle, game.player1, 0,
            )?;
            call_allow_from_remaining(
                &inco, &signer, &system_program, ctx.remaining_accounts,
                outcome_handle, game.player2, 2,
            )?;
        }

        // Grant player2 access to player1's move (move1)
        if ctx.remaining_accounts.len() >= 6 {
            call_allow_from_remaining(
                &inco, &signer, &system_program, ctx.remaining_accounts,
                game.move1, game.player2, 4,
            )?;
        }

        // Grant player1 access to player2's move (move2)
        if ctx.remaining_accounts.len() >= 8 {
            call_allow_from_remaining(
                &inco, &signer, &system_program, ctx.remaining_accounts,
                move2, game.player1, 6,
            )?;
        }

        Ok(())
    }

    // ─────────────────────────────────────────────────────────────────────────
    // SINGLE PLAYER  (player vs CPU using e_rand % 3)
    // ─────────────────────────────────────────────────────────────────────────

    /// Single-player: player submits encrypted move, CPU move derived from
    /// e_rand() % 3 (all encrypted). Outcome resolved immediately.
    /// remaining_accounts:
    ///   [0] allowance_account (mut) – PDA([outcome_handle, player])
    ///   [1] player address (readonly)
    ///   [2] allowance_account (mut) – PDA([cpu_move_handle, player])
    ///   [3] player address (readonly)
    pub fn play_single_player<'info>(
        ctx: Context<'_, '_, '_, 'info, PlaySinglePlayer<'info>>,
        encrypted_move: Vec<u8>,
        input_type: u8,
    ) -> Result<()> {
        let game = &mut ctx.accounts.game;
        let inco = ctx.accounts.inco_lightning_program.to_account_info();
        let signer = ctx.accounts.player.to_account_info();

        // Encrypt player move
        let cpi_ctx = CpiContext::new(inco.clone(), Operation { signer: signer.clone() });
        let player_move: Euint128 = new_euint128(cpi_ctx, encrypted_move, input_type)?;

        // Generate CPU random move: e_rand() % 3  (fully encrypted)
        let cpi_rand = CpiContext::new(inco.clone(), Operation { signer: signer.clone() });
        let rand_val: Euint128 = e_rand(cpi_rand, 0)?;

        let cpi_modulo_divisor = CpiContext::new(inco.clone(), Operation { signer: signer.clone() });
        let three: Euint128 = as_euint128(cpi_modulo_divisor, MOVE_COUNT)?;

        let cpi_rem = CpiContext::new(inco.clone(), Operation { signer: signer.clone() });
        let cpu_move: Euint128 = e_rem(cpi_rem, rand_val, three, 0)?;

        // ── Determine winner ───────────────────────────────────────────────
        let (outcome_handle, player_wins_enc, cpu_wins_enc) =
            compute_outcome(&inco, &signer, player_move, cpu_move)?;

        game.player1 = ctx.accounts.player.key();
        game.player2 = Pubkey::default();
        game.move1 = player_move;
        game.move2 = cpu_move;
        game.outcome_handle = outcome_handle;
        game.is_single_player = true;
        game.outcome = Outcome::Resolved;

        // Update win counters
        let cpi_pw = CpiContext::new(inco.clone(), Operation { signer: signer.clone() });
        let p1_enc_current = as_euint128(cpi_pw, game.player1_wins as u128)?;
        let cpi_pw2 = CpiContext::new(inco.clone(), Operation { signer: signer.clone() });
        let new_p1_wins = inco_lightning::cpi::e_add(cpi_pw2, p1_enc_current, player_wins_enc, 0)?;

        let cpi_cw = CpiContext::new(inco.clone(), Operation { signer: signer.clone() });
        let p2_enc_current = as_euint128(cpi_cw, game.player2_wins as u128)?;
        let cpi_cw2 = CpiContext::new(inco.clone(), Operation { signer: signer.clone() });
        let new_p2_wins = inco_lightning::cpi::e_add(cpi_cw2, p2_enc_current, cpu_wins_enc, 0)?;

        game.p1_wins_handle = new_p1_wins;
        game.p2_wins_handle = new_p2_wins;

        let system_program = ctx.accounts.system_program.to_account_info();

        // Grant player decryption access to the outcome
        if ctx.remaining_accounts.len() >= 2 {
            call_allow_from_remaining(
                &inco, &signer, &system_program,
                ctx.remaining_accounts, outcome_handle, game.player1, 0,
            )?;
        }

        // Grant player decryption access to the CPU's move
        if ctx.remaining_accounts.len() >= 4 {
            call_allow_from_remaining(
                &inco, &signer, &system_program,
                ctx.remaining_accounts, cpu_move, game.player1, 2,
            )?;
        }

        Ok(())
    }
}

// ========== OUTCOME COMPUTATION (PURE ENCRYPTED LOGIC) ==========

/// Compute the RPS outcome using only encrypted operations.
///
/// Encoding:
///   move 0 = Rock, 1 = Paper, 2 = Scissors
///   outcome 0 = Player1 wins, 1 = Player2 wins, 2 = Draw
///
/// Returns (outcome_handle, p1_wins_increment, p2_wins_increment)
/// where the increment handles are encrypted 0 or 1.
fn compute_outcome<'info>(
    inco: &AccountInfo<'info>,
    signer: &AccountInfo<'info>,
    move1: Euint128,
    move2: Euint128,
) -> Result<(Euint128, Euint128, Euint128)> {
    // ── Draw check ────────────────────────────────────────────────────────
    let cpi = CpiContext::new(inco.clone(), Operation { signer: signer.clone() });
    let is_draw: Ebool = e_eq(cpi, move1, move2, 0)?;

    // ── Player1 wins check ────────────────────────────────────────────────
    // Rock(0) beats Scissors(2): move1==0 && move2==2  =>  (move2 - move1 + 3) % 3 == 2
    // Paper(1) beats Rock(0):    move1==1 && move2==0
    // Scissors(2) beats Paper(1):move1==2 && move2==1
    // Compact formula: player1 wins when (move1 - move2 + 3) % 3 == 1
    // We compute this fully encrypted using e_rem.

    // three_enc  = as_euint128(3)
    let cpi_3a = CpiContext::new(inco.clone(), Operation { signer: signer.clone() });
    let three: Euint128 = as_euint128(cpi_3a, 3)?;

    // diff = move1 + 3 - move2  (always positive within [0,5])
    let cpi_add3 = CpiContext::new(inco.clone(), Operation { signer: signer.clone() });
    let move1_plus3 = inco_lightning::cpi::e_add(cpi_add3, move1, three, 0)?;

    let cpi_sub = CpiContext::new(inco.clone(), Operation { signer: signer.clone() });
    let diff = inco_lightning::cpi::e_sub(cpi_sub, move1_plus3, move2, 0)?;

    // diff_mod3 = diff % 3
    let cpi_3b = CpiContext::new(inco.clone(), Operation { signer: signer.clone() });
    let three2: Euint128 = as_euint128(cpi_3b, 3)?;

    let cpi_rem = CpiContext::new(inco.clone(), Operation { signer: signer.clone() });
    let diff_mod3: Euint128 = e_rem(cpi_rem, diff, three2, 0)?;

    // p1_wins when diff_mod3 == 1
    let cpi_one = CpiContext::new(inco.clone(), Operation { signer: signer.clone() });
    let one_enc: Euint128 = as_euint128(cpi_one, 1)?;

    let cpi_eq = CpiContext::new(inco.clone(), Operation { signer: signer.clone() });
    let p1_wins_bool: Ebool = e_eq(cpi_eq, diff_mod3, one_enc, 0)?;

    // ── Build outcome handle ───────────────────────────────────────────────
    // outcome = if draw → 2, elif p1_wins → 0, else → 1
    let cpi_0 = CpiContext::new(inco.clone(), Operation { signer: signer.clone() });
    let zero_enc: Euint128 = as_euint128(cpi_0, 0)?;

    let cpi_1 = CpiContext::new(inco.clone(), Operation { signer: signer.clone() });
    let one_enc2: Euint128 = as_euint128(cpi_1, 1)?;

    let cpi_2 = CpiContext::new(inco.clone(), Operation { signer: signer.clone() });
    let two_enc: Euint128 = as_euint128(cpi_2, 2)?;

    // if p1_wins_bool → 0 else → 1   (p1_wins or p2_wins)
    let cpi_sel1 = CpiContext::new(inco.clone(), Operation { signer: signer.clone() });
    let winner_enc: Euint128 = e_select(cpi_sel1, p1_wins_bool, zero_enc, one_enc2, 0)?;

    // if draw → 2 else → winner_enc
    let cpi_sel2 = CpiContext::new(inco.clone(), Operation { signer: signer.clone() });
    let outcome_handle: Euint128 = e_select(cpi_sel2, is_draw, two_enc, winner_enc, 0)?;

    // ── Build win increment handles (encrypted 0 or 1) ───────────────────
    // p1_wins_enc = e_select(p1_wins_bool, 1, 0)
    let cpi_w0a = CpiContext::new(inco.clone(), Operation { signer: signer.clone() });
    let w0a: Euint128 = as_euint128(cpi_w0a, 0)?;
    let cpi_w1a = CpiContext::new(inco.clone(), Operation { signer: signer.clone() });
    let w1a: Euint128 = as_euint128(cpi_w1a, 1)?;
    let cpi_p1sel = CpiContext::new(inco.clone(), Operation { signer: signer.clone() });
    let p1_wins_enc: Euint128 = e_select(cpi_p1sel, p1_wins_bool, w1a, w0a, 0)?;

    // p2_wins when diff_mod3 == 2  (i.e. not draw and not p1 wins)
    let cpi_twoc = CpiContext::new(inco.clone(), Operation { signer: signer.clone() });
    let two_enc_check: Euint128 = as_euint128(cpi_twoc, 2)?;

    // We need diff_mod3 again – recompute to avoid reusing handles
    let cpi_3c = CpiContext::new(inco.clone(), Operation { signer: signer.clone() });
    let three3: Euint128 = as_euint128(cpi_3c, 3)?;
    let cpi_add3b = CpiContext::new(inco.clone(), Operation { signer: signer.clone() });
    let move1_plus3b = inco_lightning::cpi::e_add(cpi_add3b, move1, three3, 0)?;
    let cpi_sub2 = CpiContext::new(inco.clone(), Operation { signer: signer.clone() });
    let diff2 = inco_lightning::cpi::e_sub(cpi_sub2, move1_plus3b, move2, 0)?;
    let cpi_3d = CpiContext::new(inco.clone(), Operation { signer: signer.clone() });
    let three4: Euint128 = as_euint128(cpi_3d, 3)?;
    let cpi_rem2 = CpiContext::new(inco.clone(), Operation { signer: signer.clone() });
    let diff_mod3_2: Euint128 = e_rem(cpi_rem2, diff2, three4, 0)?;

    let cpi_eq2 = CpiContext::new(inco.clone(), Operation { signer: signer.clone() });
    let p2_wins_bool: Ebool = e_eq(cpi_eq2, diff_mod3_2, two_enc_check, 0)?;

    let cpi_w0b = CpiContext::new(inco.clone(), Operation { signer: signer.clone() });
    let w0b: Euint128 = as_euint128(cpi_w0b, 0)?;
    let cpi_w1b = CpiContext::new(inco.clone(), Operation { signer: signer.clone() });
    let w1b: Euint128 = as_euint128(cpi_w1b, 1)?;
    let cpi_p2sel = CpiContext::new(inco.clone(), Operation { signer: signer.clone() });
    let p2_wins_enc: Euint128 = e_select(cpi_p2sel, p2_wins_bool, w1b, w0b, 0)?;

    Ok((outcome_handle, p1_wins_enc, p2_wins_enc))
}

// ========== HELPER ==========

fn call_allow_from_remaining<'info>(
    inco_program: &AccountInfo<'info>,
    signer: &AccountInfo<'info>,
    system_program: &AccountInfo<'info>,
    remaining_accounts: &[AccountInfo<'info>],
    handle: Euint128,
    allowed_pubkey: Pubkey,
    account_offset: usize,
) -> Result<()> {
    if remaining_accounts.len() < account_offset + 2 {
        return Err(RpsError::MissingAllowanceAccounts.into());
    }

    let allowance_account = &remaining_accounts[account_offset];
    let allowed_address = &remaining_accounts[account_offset + 1];

    let cpi_ctx = CpiContext::new(
        inco_program.clone(),
        Allow {
            allowance_account: allowance_account.clone(),
            signer: signer.clone(),
            allowed_address: allowed_address.clone(),
            system_program: system_program.clone(),
        },
    );

    allow(cpi_ctx, handle.0, true, allowed_pubkey)?;
    Ok(())
}

// ========== ACCOUNT TYPES ==========

#[derive(AnchorSerialize, AnchorDeserialize, Clone, PartialEq, Eq, Debug)]
pub enum Outcome {
    Pending,
    Resolved,
}

impl Default for Outcome {
    fn default() -> Self {
        Outcome::Pending
    }
}

#[account]
pub struct Game {
    /// Player 1 pubkey (also the single-player's pubkey)
    pub player1: Pubkey,
    /// Player 2 pubkey (Pubkey::default() for single-player)
    pub player2: Pubkey,
    /// Encrypted move of player 1
    pub move1: Euint128,
    /// Encrypted move of player 2 (or CPU in single-player mode)
    pub move2: Euint128,
    /// Encrypted outcome handle (0=p1 wins, 1=p2/cpu wins, 2=draw)
    pub outcome_handle: Euint128,
    /// Encrypted running win counter for player1
    pub p1_wins_handle: Euint128,
    /// Encrypted running win counter for player2 / CPU
    pub p2_wins_handle: Euint128,
    pub outcome: Outcome,
    pub is_single_player: bool,
    /// Plain counters kept in sync with handles for convenience
    pub player1_wins: u64,
    pub player2_wins: u64,
}

impl Game {
    // 2 pubkeys (64) + 6 Euint128 (6*16=96) + 1 byte outcome + 1 bool + 2 u64 (16)
    pub const LEN: usize = 64 + 96 + 1 + 1 + 16;
}

// ========== ACCOUNT CONTEXTS ==========

#[derive(Accounts)]
pub struct CreateGame<'info> {
    #[account(
        init,
        payer = player1,
        space = 8 + Game::LEN
    )]
    pub game: Account<'info, Game>,
    #[account(mut)]
    pub player1: Signer<'info>,
    pub system_program: Program<'info, System>,
    /// CHECK: Inco Lightning program
    #[account(address = INCO_LIGHTNING_ID)]
    pub inco_lightning_program: AccountInfo<'info>,
}

#[derive(Accounts)]
pub struct JoinGame<'info> {
    #[account(
        mut,
        constraint = game.outcome == Outcome::Pending @ RpsError::GameAlreadyResolved,
        constraint = game.player2 == Pubkey::default() @ RpsError::GameAlreadyFull,
        constraint = !game.is_single_player @ RpsError::WrongGameMode,
    )]
    pub game: Account<'info, Game>,
    #[account(mut)]
    pub player2: Signer<'info>,
    pub system_program: Program<'info, System>,
    /// CHECK: Inco Lightning program
    #[account(address = INCO_LIGHTNING_ID)]
    pub inco_lightning_program: AccountInfo<'info>,
}

#[derive(Accounts)]
pub struct PlaySinglePlayer<'info> {
    #[account(
        init,
        payer = player,
        space = 8 + Game::LEN
    )]
    pub game: Account<'info, Game>,
    #[account(mut)]
    pub player: Signer<'info>,
    pub system_program: Program<'info, System>,
    /// CHECK: Inco Lightning program
    #[account(address = INCO_LIGHTNING_ID)]
    pub inco_lightning_program: AccountInfo<'info>,
}

// ========== ERRORS ==========

#[error_code]
pub enum RpsError {
    #[msg("Game is already full")]
    GameAlreadyFull,
    #[msg("Game has already been resolved")]
    GameAlreadyResolved,
    #[msg("Wrong game mode")]
    WrongGameMode,
    #[msg("Missing allowance accounts in remaining_accounts")]
    MissingAllowanceAccounts,
}

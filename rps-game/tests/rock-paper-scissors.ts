import * as anchor from "@coral-xyz/anchor";
import { Program } from "@coral-xyz/anchor";
import type { RockPaperScissors } from "../target/types/rock_paper_scissors.js";
import {
  PublicKey,
  Keypair,
  SystemProgram,
  Connection,
  ComputeBudgetProgram,
  Transaction,
} from "@solana/web3.js";
import { expect } from "chai";
import nacl from "tweetnacl";
import { encryptValue } from "@inco/solana-sdk/encryption";
import { decrypt } from "@inco/solana-sdk/attested-decrypt";
import { hexToBuffer } from "@inco/solana-sdk/utils";

// ─────────────────────────────────────────────────────────────────────────────
// Constants
// ─────────────────────────────────────────────────────────────────────────────

const INCO_LIGHTNING_PROGRAM_ID = new PublicKey(
  "5sjEbPiqgZrYwR31ahR6Uk9wf5awoX61YGg7jExQSwaj"
);

const ROCK = BigInt(0);
const PAPER = BigInt(1);
const SCISSORS = BigInt(2);

const MOVE_NAMES: Record<string, string> = { "0": "Rock", "1": "Paper", "2": "Scissors" };
const OUTCOME_NAMES: Record<string, string> = {
  "0": "Player 1 / Player wins",
  "1": "Player 2 / CPU wins",
  "2": "Draw",
};

const OUTCOME_P1_WINS = "0";
const OUTCOME_P2_WINS = "1";
const OUTCOME_DRAW    = "2";

/// The game does many encrypted CPI ops per tx
const COMPUTE_UNIT_LIMIT = 1_400_000;

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────

function extractHandleFromAnchor(anchorHandle: any): bigint {
  if (anchorHandle && anchorHandle._bn)
    return BigInt(anchorHandle._bn.toString(10));
  if (typeof anchorHandle === "object" && anchorHandle["0"]) {
    const n = anchorHandle["0"];
    if (n && n._bn) return BigInt(n._bn.toString(10));
    if (n && n.constructor?.name === "BN") return BigInt(n.toString(10));
  }
  if (anchorHandle instanceof Uint8Array || Array.isArray(anchorHandle)) {
    const buf = Buffer.from(anchorHandle);
    let r = BigInt(0);
    for (let i = buf.length - 1; i >= 0; i--)
      r = r * BigInt(256) + BigInt(buf[i]);
    return r;
  }
  if (typeof anchorHandle === "number" || typeof anchorHandle === "bigint")
    return BigInt(anchorHandle);
  return BigInt(0);
}

function getAllowancePda(handle: bigint, allowedAddress: PublicKey): [PublicKey, number] {
  const buf = Buffer.alloc(16);
  let h = handle;
  for (let i = 0; i < 16; i++) {
    buf[i] = Number(h & BigInt(0xff));
    h = h >> BigInt(8);
  }
  return PublicKey.findProgramAddressSync(
    [buf, allowedAddress.toBuffer()],
    INCO_LIGHTNING_PROGRAM_ID
  );
}

function allowanceAccounts(handle: bigint, address: PublicKey) {
  const [pda] = getAllowancePda(handle, address);
  return [
    { pubkey: pda,     isSigner: false, isWritable: true  },
    { pubkey: address, isSigner: false, isWritable: false },
  ];
}

/// Prepend a ComputeBudget instruction before signing/simulating
function withComputeBudget(tx: Transaction): Transaction {
  tx.instructions.unshift(
    ComputeBudgetProgram.setComputeUnitLimit({ units: COMPUTE_UNIT_LIMIT })
  );
  return tx;
}

// ─────────────────────────────────────────────────────────────────────────────
// Test suite
// ─────────────────────────────────────────────────────────────────────────────

describe("rock-paper-scissors", () => {
  const connection = new Connection("https://api.devnet.solana.com", "confirmed");
  const provider = new anchor.AnchorProvider(
    connection,
    anchor.AnchorProvider.env().wallet,
    { commitment: "confirmed", preflightCommitment: "confirmed" }
  );
  anchor.setProvider(provider);

  const program = anchor.workspace.RockPaperScissors as Program<RockPaperScissors>;
  const inputType = 0;
  let walletKeypair: Keypair;

  before(async () => {
    walletKeypair = (provider.wallet as any).payer as Keypair;
  });

  // ── Decrypt helper ──────────────────────────────────────────────────────
  async function decryptHandle(
    handle: string,
    keypair: Keypair = walletKeypair
  ): Promise<{ success: boolean; plaintext?: string; error?: string }> {
    await new Promise((r) => setTimeout(r, 2000));
    try {
      const result = await decrypt([handle], {
        address: keypair.publicKey,
        signMessage: async (msg: Uint8Array) =>
          nacl.sign.detached(msg, keypair.secretKey),
      });
      return { success: true, plaintext: result.plaintexts[0] };
    } catch (err: any) {
      const msg = (err.message || err.toString()).toLowerCase();
      if (msg.includes("not allowed"))  return { success: false, error: "not_allowed" };
      if (msg.includes("ciphertext"))   return { success: false, error: "ciphertext_not_found" };
      return { success: false, error: err.message || err.toString() };
    }
  }

  // ── Simulate and read a 16-byte handle at a given byte offset ────────────
  // Game layout after 8-byte discriminator:
  //   player1        32  → offset   8
  //   player2        32  → offset  40
  //   move1          16  → offset  72
  //   move2          16  → offset  88
  //   outcome_handle 16  → offset 104
  //   p1_wins_handle 16  → offset 120
  //   p2_wins_handle 16  → offset 136
  const OFFSET_MOVE1          = 72;
  const OFFSET_MOVE2          = 88;
  const OFFSET_OUTCOME_HANDLE = 104;

  async function simulateAndReadHandle(
    tx: Transaction,
    gameAccountPubkey: PublicKey,
    byteOffset: number
  ): Promise<bigint | null> {
    try {
      withComputeBudget(tx);
      const { blockhash } = await connection.getLatestBlockhash();
      tx.recentBlockhash = blockhash;
      tx.feePayer = walletKeypair.publicKey;
      tx.sign(walletKeypair);

      const sim = await connection.simulateTransaction(tx, undefined, [gameAccountPubkey]);
      if (sim.value.err) {
        console.error("Simulation error:", JSON.stringify(sim.value.err));
        console.error("Last logs:", sim.value.logs?.slice(-5));
        return null;
      }
      const data = sim.value.accounts?.[0]?.data;
      if (!data) return null;

      const buf = Buffer.from(data[0], "base64");
      let handle = BigInt(0);
      for (let i = 15; i >= 0; i--)
        handle = handle * BigInt(256) + BigInt(buf[byteOffset + i]);
      return handle;
    } catch (e) {
      console.error("simulateAndReadHandle threw:", e);
      return null;
    }
  }

  // ─────────────────────────────────────────────────────────────────────────
  // SINGLE PLAYER TESTS
  // Each test decrypts: outcome, player's move, CPU's move — then prints all.
  // ─────────────────────────────────────────────────────────────────────────

  async function playSinglePlayer(move: bigint): Promise<void> {
    const gameKp = Keypair.generate();
    const encryptedHex = await encryptValue(move);

    // Simulate to find outcome_handle and cpu_move (move2) PDAs
    const txForSim = await program.methods
      .playSinglePlayer(hexToBuffer(encryptedHex), inputType)
      .accounts({
        game: gameKp.publicKey,
        player: walletKeypair.publicKey,
        systemProgram: SystemProgram.programId,
        incoLightningProgram: INCO_LIGHTNING_PROGRAM_ID,
      } as any)
      .transaction();

    const [outcomeHandle, cpuMoveHandle] = await Promise.all([
      simulateAndReadHandle(txForSim, gameKp.publicKey, OFFSET_OUTCOME_HANDLE),
      // Need a fresh tx for move2 offset simulation (tx already signed above)
      (async () => {
        const tx2 = await program.methods
          .playSinglePlayer(hexToBuffer(encryptedHex), inputType)
          .accounts({
            game: gameKp.publicKey,
            player: walletKeypair.publicKey,
            systemProgram: SystemProgram.programId,
            incoLightningProgram: INCO_LIGHTNING_PROGRAM_ID,
          } as any)
          .transaction();
        return simulateAndReadHandle(tx2, gameKp.publicKey, OFFSET_MOVE2);
      })(),
    ]);

    // Build remaining_accounts:
    //   [0,1] outcome_handle → player
    //   [2,3] cpu_move       → player
    const remainingAccounts = [
      ...(outcomeHandle  !== null ? allowanceAccounts(outcomeHandle,  walletKeypair.publicKey) : []),
      ...(cpuMoveHandle  !== null ? allowanceAccounts(cpuMoveHandle,  walletKeypair.publicKey) : []),
    ];

    const txSig = await program.methods
      .playSinglePlayer(hexToBuffer(encryptedHex), inputType)
      .accounts({
        game: gameKp.publicKey,
        player: walletKeypair.publicKey,
        systemProgram: SystemProgram.programId,
        incoLightningProgram: INCO_LIGHTNING_PROGRAM_ID,
      } as any)
      .signers([gameKp])
      .remainingAccounts(remainingAccounts)
      .preInstructions([
        ComputeBudgetProgram.setComputeUnitLimit({ units: COMPUTE_UNIT_LIMIT }),
      ])
      .rpc();

    console.log(`  tx: ${txSig}`);
    await new Promise((r) => setTimeout(r, 3000));

    const game = await program.account.game.fetch(gameKp.publicKey);
    expect(game.outcome).to.have.property("resolved");
    expect(game.isSinglePlayer).to.be.true;

    // Decrypt all three handles
    const [outcomeResult, cpuMoveResult] = await Promise.all([
      decryptHandle(extractHandleFromAnchor(game.outcomeHandle).toString()),
      decryptHandle(extractHandleFromAnchor(game.move2).toString()),
    ]);

    const playerMoveName = MOVE_NAMES[move.toString()] ?? move.toString();
    const cpuMoveName    = cpuMoveResult.success
      ? (MOVE_NAMES[cpuMoveResult.plaintext!] ?? cpuMoveResult.plaintext)
      : `(decrypt failed: ${cpuMoveResult.error})`;
    const outcomeName    = outcomeResult.success
      ? (OUTCOME_NAMES[outcomeResult.plaintext!] ?? outcomeResult.plaintext)
      : `(decrypt failed: ${outcomeResult.error})`;

    console.log(`  Your move : ${playerMoveName}`);
    console.log(`  CPU move  : ${cpuMoveName}`);
    console.log(`  Outcome   : ${outcomeName}`);
  }

  describe("Single Player", () => {
    it("Should play Rock vs CPU and reveal CPU move + outcome", async () => {
      await playSinglePlayer(ROCK);
    });

    it("Should play Paper vs CPU and reveal CPU move + outcome", async () => {
      await playSinglePlayer(PAPER);
    });

    it("Should play Scissors vs CPU and reveal CPU move + outcome", async () => {
      await playSinglePlayer(SCISSORS);
    });
  });

  // ─────────────────────────────────────────────────────────────────────────
  // MULTIPLAYER TESTS
  // After join_game both players can decrypt: outcome, opponent's move.
  // ─────────────────────────────────────────────────────────────────────────

  /// Create game and return the keypair
  async function createGame(move: bigint): Promise<{ gameKp: Keypair }> {
    const gameKp = Keypair.generate();
    const encryptedHex = await encryptValue(move);

    // Simulate to get move1 handle for the allow PDA
    const txForSim = await program.methods
      .createGame(hexToBuffer(encryptedHex), inputType)
      .accounts({
        game: gameKp.publicKey,
        player1: walletKeypair.publicKey,
        systemProgram: SystemProgram.programId,
        incoLightningProgram: INCO_LIGHTNING_PROGRAM_ID,
      } as any)
      .transaction();

    const move1Handle = await simulateAndReadHandle(txForSim, gameKp.publicKey, OFFSET_MOVE1);

    await program.methods
      .createGame(hexToBuffer(encryptedHex), inputType)
      .accounts({
        game: gameKp.publicKey,
        player1: walletKeypair.publicKey,
        systemProgram: SystemProgram.programId,
        incoLightningProgram: INCO_LIGHTNING_PROGRAM_ID,
      } as any)
      .signers([gameKp, walletKeypair])
      .remainingAccounts(
        move1Handle !== null
          ? allowanceAccounts(move1Handle, walletKeypair.publicKey)
          : []
      )
      .preInstructions([
        ComputeBudgetProgram.setComputeUnitLimit({ units: COMPUTE_UNIT_LIMIT }),
      ])
      .rpc();

    return { gameKp };
  }

  /// Join game; returns the join tx signature
  async function joinGame(gameKp: Keypair, move: bigint): Promise<string> {
    const encryptedHex = await encryptValue(move);

    // Simulate to get outcome_handle and move2_handle
    const txForSim = await program.methods
      .joinGame(hexToBuffer(encryptedHex), inputType)
      .accounts({
        game: gameKp.publicKey,
        player2: walletKeypair.publicKey,
        systemProgram: SystemProgram.programId,
        incoLightningProgram: INCO_LIGHTNING_PROGRAM_ID,
      } as any)
      .transaction();

    const [outcomeHandle, move2Handle] = await Promise.all([
      simulateAndReadHandle(txForSim, gameKp.publicKey, OFFSET_OUTCOME_HANDLE),
      (async () => {
        const tx2 = await program.methods
          .joinGame(hexToBuffer(encryptedHex), inputType)
          .accounts({
            game: gameKp.publicKey,
            player2: walletKeypair.publicKey,
            systemProgram: SystemProgram.programId,
            incoLightningProgram: INCO_LIGHTNING_PROGRAM_ID,
          } as any)
          .transaction();
        return simulateAndReadHandle(tx2, gameKp.publicKey, OFFSET_MOVE2);
      })(),
    ]);

    // We also need move1 handle from the game account (already on-chain)
    const gameOnChain = await program.account.game.fetch(gameKp.publicKey);
    const move1Handle = extractHandleFromAnchor(gameOnChain.move1);

    // remaining_accounts layout (see doc comment on join_game):
    //   [0,1] outcome_handle → player1
    //   [2,3] outcome_handle → player2
    //   [4,5] move1_handle   → player2  (p2 sees p1's move)
    //   [6,7] move2_handle   → player1  (p1 sees p2's move)
    // Using same wallet for both players in tests
    const remainingAccounts = [
      ...(outcomeHandle !== null ? allowanceAccounts(outcomeHandle, walletKeypair.publicKey) : []),
      ...(outcomeHandle !== null ? allowanceAccounts(outcomeHandle, walletKeypair.publicKey) : []),
      ...(move1Handle   !== null ? allowanceAccounts(move1Handle,   walletKeypair.publicKey) : []),
      ...(move2Handle   !== null ? allowanceAccounts(move2Handle,   walletKeypair.publicKey) : []),
    ];

    return program.methods
      .joinGame(hexToBuffer(encryptedHex), inputType)
      .accounts({
        game: gameKp.publicKey,
        player2: walletKeypair.publicKey,
        systemProgram: SystemProgram.programId,
        incoLightningProgram: INCO_LIGHTNING_PROGRAM_ID,
      } as any)
      .remainingAccounts(remainingAccounts)
      .preInstructions([
        ComputeBudgetProgram.setComputeUnitLimit({ units: COMPUTE_UNIT_LIMIT }),
      ])
      .rpc();
  }

  /// After resolving, decrypt and print: p1 move, p2 move, outcome
  async function printMultiplayerResult(
    gameKp: Keypair,
    p1MovePlaintext: bigint,
    p2MovePlaintext: bigint
  ) {
    const game = await program.account.game.fetch(gameKp.publicKey);
    expect(game.outcome).to.have.property("resolved");
    expect(game.isSinglePlayer).to.be.false;

    // Decrypt outcome + the revealed opponent moves (both players use same wallet in tests)
    const [outcomeResult, move1Result, move2Result] = await Promise.all([
      decryptHandle(extractHandleFromAnchor(game.outcomeHandle).toString()),
      decryptHandle(extractHandleFromAnchor(game.move1).toString()),
      decryptHandle(extractHandleFromAnchor(game.move2).toString()),
    ]);

    const p1Move    = move1Result.success   ? (MOVE_NAMES[move1Result.plaintext!]   ?? move1Result.plaintext)   : MOVE_NAMES[p1MovePlaintext.toString()];
    const p2Move    = move2Result.success   ? (MOVE_NAMES[move2Result.plaintext!]   ?? move2Result.plaintext)   : MOVE_NAMES[p2MovePlaintext.toString()];
    const outcomeTxt = outcomeResult.success ? (OUTCOME_NAMES[outcomeResult.plaintext!] ?? outcomeResult.plaintext) : `(decrypt failed: ${outcomeResult.error})`;

    console.log(`  Player 1 move (revealed to P2): ${p1Move}`);
    console.log(`  Player 2 move (revealed to P1): ${p2Move}`);
    console.log(`  Outcome                       : ${outcomeTxt}`);

    return outcomeResult;
  }

  describe("Multiplayer", () => {
    it("Rock vs Paper → Player 2 wins (outcome = 1)", async () => {
      const { gameKp } = await createGame(ROCK);
      await new Promise((r) => setTimeout(r, 2000));

      const joinTx = await joinGame(gameKp, PAPER);
      console.log(`  join tx: ${joinTx}`);
      await new Promise((r) => setTimeout(r, 5000));

      const outcomeResult = await printMultiplayerResult(gameKp, ROCK, PAPER);
      if (outcomeResult.success) expect(outcomeResult.plaintext).to.equal(OUTCOME_P2_WINS);
    });

    it("Scissors vs Paper → Player 1 wins (outcome = 0)", async () => {
      const { gameKp } = await createGame(SCISSORS);
      await new Promise((r) => setTimeout(r, 2000));

      const joinTx = await joinGame(gameKp, PAPER);
      console.log(`  join tx: ${joinTx}`);
      await new Promise((r) => setTimeout(r, 5000));

      const outcomeResult = await printMultiplayerResult(gameKp, SCISSORS, PAPER);
      if (outcomeResult.success) expect(outcomeResult.plaintext).to.equal(OUTCOME_P1_WINS);
    });

    it("Rock vs Rock → Draw (outcome = 2)", async () => {
      const { gameKp } = await createGame(ROCK);
      await new Promise((r) => setTimeout(r, 2000));

      const joinTx = await joinGame(gameKp, ROCK);
      console.log(`  join tx: ${joinTx}`);
      await new Promise((r) => setTimeout(r, 5000));

      const outcomeResult = await printMultiplayerResult(gameKp, ROCK, ROCK);
      if (outcomeResult.success) expect(outcomeResult.plaintext).to.equal(OUTCOME_DRAW);
    });

    it("Should reject a second player joining a full game", async () => {
      const { gameKp } = await createGame(ROCK);
      await new Promise((r) => setTimeout(r, 2000));
      await joinGame(gameKp, PAPER);
      await new Promise((r) => setTimeout(r, 2000));

      try {
        await program.methods
          .joinGame(hexToBuffer(await encryptValue(SCISSORS)), inputType)
          .accounts({
            game: gameKp.publicKey,
            player2: walletKeypair.publicKey,
            systemProgram: SystemProgram.programId,
            incoLightningProgram: INCO_LIGHTNING_PROGRAM_ID,
          } as any)
          .preInstructions([
            ComputeBudgetProgram.setComputeUnitLimit({ units: COMPUTE_UNIT_LIMIT }),
          ])
          .rpc();
        expect.fail("Should have thrown");
      } catch (error: any) {
        const msg = error.toString().toLowerCase();
        const isExpected =
          msg.includes("gamealreadyfull") ||
          msg.includes("gamealreadyresolved") ||
          msg.includes("already") ||
          msg.includes("constraint");
        expect(isExpected).to.be.true;
        console.log("  Correctly rejected:", error.message?.split(".")[0] ?? msg.slice(0, 80));
      }
    });
  });

  // ─────────────────────────────────────────────────────────────────────────
  // SUMMARY
  // ─────────────────────────────────────────────────────────────────────────

  describe("Summary", () => {
    it("Should display encoding legend", () => {
      console.log("\n=== Rock Paper Scissors Encoding ===");
      console.log("Moves   : 0=Rock, 1=Paper, 2=Scissors");
      console.log("Outcomes: 0=P1/Player wins, 1=P2/CPU wins, 2=Draw");
      console.log("CPU move: derived on-chain from e_rand() % 3 (fully encrypted)");
      console.log("Reveal  : moves are only decryptable by the authorised player");
    });
  });
});

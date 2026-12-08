import {
  AccountRole,
  createNoopSigner,
  type AccountMeta,
  type Address,
  type Instruction,
  type TransactionSigner,
} from "@solana/kit";
import {
  ASSOCIATED_TOKEN_PROGRAM_ID,
  LP_ESCROW_PROGRAM_ADDRESS,
  SPL_TOKEN_PROGRAM_ID,
  SYSTEM_PROGRAM_ID,
  UNIVERSAL_AMM_PROGRAM_ADDRESS,
  deriveAssociatedTokenAddress,
  deriveEscrowLpVaultPda,
  deriveEventAuthorityPda,
  deriveLpEscrowPda,
  deriveLpMintPda,
  derivePoolAuthorityPda,
  derivePoolVaultPda,
} from "./address.js";
import {
  sourceRequiresCpiGuardDelegate,
  wrapWithCpiGuardIfRequired,
  type CpiGuardLeg,
} from "./cpiGuard.js";
import {
  getClaimLockedFeeInstruction,
  getCleanupUnactivatedPoolInstruction,
  getCollectCreatorFeePermissionlessInstruction,
  getCollectEscrowExcessLamportsInstruction,
  getCollectExcessLamportsInstruction,
  getCollectProtocolAndFundFeesInstruction,
  getDepositInstruction,
  getInitializeAmmConfigInstruction,
  getInitializeInstruction,
  getLockLpInstruction,
  getSwapBaseInInstruction,
  getSwapBaseOutInstruction,
  getUnlockVestedLpInstruction,
  getUpdatePoolStatusInstruction,
  getWithdrawInstruction,
  getZapInInstruction,
  getZapOutInstruction,
} from "./generated/index.js";
import {
  appendMemoProgramIfRequired,
  type TokenAccountStateInput,
} from "./memo.js";

function withTrailingAccounts<TInstruction extends Instruction>(
  ix: TInstruction,
  trailing: readonly AccountMeta[],
): TInstruction {
  if (trailing.length === 0) {
    return ix;
  }
  return Object.freeze({
    ...ix,
    accounts: [...(ix.accounts ?? []), ...trailing],
  }) as TInstruction;
}

function signerAddress(input: TransactionSigner | Address): Address {
  return typeof input === "object" && input !== null && "address" in input
    ? input.address
    : input;
}

function toSignerInput(input: TransactionSigner | Address): TransactionSigner {
  return typeof input === "object" && input !== null && "address" in input
    ? input
    : createNoopSigner(input);
}

export interface InitializePoolSdkParams {
  readonly creator: TransactionSigner | Address;
  readonly ammConfig: Address;
  readonly poolState: TransactionSigner | Address;
  readonly token0Mint: Address;
  readonly token1Mint: Address;
  readonly creatorToken0: Address;
  readonly creatorToken1: Address;
  readonly creatorLpAta?: TransactionSigner | Address;
  readonly token0Program: Address;
  readonly token1Program: Address;
  readonly curveType?: number;
  readonly addressingMode?: number;
  readonly feeCollectionMode?: number;
  readonly enableTwap?: boolean;
  readonly sandboxedHookOptIn?: boolean;
  readonly poolNonce?: number;
  readonly creatorFeeRate?: number;
  readonly initAmount0: bigint;
  readonly initAmount1: bigint;
  readonly openTime?: bigint;
  readonly includeAssociatedTokenProgram?: boolean;
  readonly badgeOrRegistryAccounts?: readonly AccountMeta[];
  readonly hook0ExtraAccounts?: readonly AccountMeta[];
  readonly hook1ExtraAccounts?: readonly AccountMeta[];
  readonly programAddress?: Address;
}

export async function buildInitializePoolInstruction(
  params: InitializePoolSdkParams,
): Promise<Instruction> {
  const programAddress =
    params.programAddress ?? UNIVERSAL_AMM_PROGRAM_ADDRESS;
  const poolAddr = signerAddress(params.poolState);
  const [[poolAuthority], [lpMint], [token0Vault], [token1Vault], [eventAuthority]] =
    await Promise.all([
      derivePoolAuthorityPda(poolAddr, programAddress),
      deriveLpMintPda(poolAddr, programAddress),
      derivePoolVaultPda(poolAddr, params.token0Mint, programAddress),
      derivePoolVaultPda(poolAddr, params.token1Mint, programAddress),
      deriveEventAuthorityPda(programAddress),
    ]);

  const creatorLpAta =
    params.creatorLpAta ??
    (await deriveAssociatedTokenAddress(
      signerAddress(params.creator),
      lpMint,
      SPL_TOKEN_PROGRAM_ID,
    ));

  const hook0 = params.hook0ExtraAccounts ?? [];
  const hook1 = params.hook1ExtraAccounts ?? [];
  const metaExtras: AccountMeta[] = [];
  if (params.includeAssociatedTokenProgram ?? true) {
    metaExtras.push({
      address: ASSOCIATED_TOKEN_PROGRAM_ID,
      role: AccountRole.READONLY,
    });
  }
  if (params.badgeOrRegistryAccounts) {
    metaExtras.push(...params.badgeOrRegistryAccounts);
  }

  const base = getInitializeInstruction(
    {
      creator: toSignerInput(params.creator),
      ammConfig: params.ammConfig,
      poolAuthority,
      poolState: params.poolState,
      token0Mint: params.token0Mint,
      token1Mint: params.token1Mint,
      lpMint,
      creatorToken0: params.creatorToken0,
      creatorToken1: params.creatorToken1,
      creatorLpAta,
      token0Vault,
      token1Vault,
      token0Program: params.token0Program,
      token1Program: params.token1Program,
      lpTokenProgram: SPL_TOKEN_PROGRAM_ID,
      systemProgram: SYSTEM_PROGRAM_ID,
      eventAuthority,
      program: programAddress,
      curveType: params.curveType ?? 0,
      addressingMode: params.addressingMode ?? 0,
      feeCollectionMode: params.feeCollectionMode ?? 0,
      enableTwap: params.enableTwap ? 1 : 0,
      hook0AccountsLen: hook0.length,
      hook1AccountsLen: hook1.length,
      sandboxedHookOptIn: params.sandboxedHookOptIn ? 1 : 0,
      poolNonce: params.poolNonce ?? 0,
      creatorFeeRate: params.creatorFeeRate ?? 0,
      initAmount0: params.initAmount0,
      initAmount1: params.initAmount1,
      openTime: params.openTime ?? 0n,
    },
    { programAddress },
  );

  return withTrailingAccounts(base, [...metaExtras, ...hook0, ...hook1]);
}

export interface SwapBaseInSdkParams {
  readonly payer: TransactionSigner | Address;
  readonly poolState: Address;
  readonly userInputToken: Address;
  readonly userOutputToken: Address;
  readonly inputVault: Address;
  readonly outputVault: Address;
  readonly inputTokenProgram: Address;
  readonly outputTokenProgram: Address;
  readonly inputTokenMint: Address;
  readonly outputTokenMint: Address;
  readonly inputTokenDecimals: number;
  readonly amountIn: bigint;
  readonly minimumAmountOut: bigint;
  readonly referralTokenAccount?: Address;
  readonly hookInExtraAccounts?: readonly AccountMeta[];
  readonly hookOutExtraAccounts?: readonly AccountMeta[];
  readonly userInputTokenState?: TokenAccountStateInput;
  readonly userOutputTokenState?: TokenAccountStateInput;
  readonly referralTokenAccountState?: TokenAccountStateInput;
  readonly cpiGuardDelegate?: TransactionSigner | Address;
  readonly programAddress?: Address;
}

export async function buildSwapBaseInInstructions(
  params: SwapBaseInSdkParams,
): Promise<readonly Instruction[]> {
  const programAddress =
    params.programAddress ?? UNIVERSAL_AMM_PROGRAM_ADDRESS;
  const [[poolAuthority], [eventAuthority]] = await Promise.all([
    derivePoolAuthorityPda(params.poolState, programAddress),
    deriveEventAuthorityPda(programAddress),
  ]);
  const hookIn = params.hookInExtraAccounts ?? [];
  const hookOut = params.hookOutExtraAccounts ?? [];
  const hasReferral = params.referralTokenAccount ? 1 : 0;

  const buildSingle = (authority: TransactionSigner | Address | null) => {
    const base = getSwapBaseInInstruction(
      {
        payer: toSignerInput(authority ?? params.payer),
        poolAuthority,
        poolState: params.poolState,
        userInputToken: params.userInputToken,
        userOutputToken: params.userOutputToken,
        inputVault: params.inputVault,
        outputVault: params.outputVault,
        inputTokenProgram: params.inputTokenProgram,
        outputTokenProgram: params.outputTokenProgram,
        inputTokenMint: params.inputTokenMint,
        outputTokenMint: params.outputTokenMint,
        eventAuthority,
        program: programAddress,
        hasReferral,
        hookInAccountsLen: hookIn.length,
        hookOutAccountsLen: hookOut.length,
        amountIn: params.amountIn,
        minimumAmountOut: params.minimumAmountOut,
      },
      { programAddress },
    );
    const trailing: AccountMeta[] = [];
    if (params.referralTokenAccount) {
      trailing.push({
        address: params.referralTokenAccount,
        role: AccountRole.WRITABLE,
      });
    }
    trailing.push(...hookIn, ...hookOut);
    return appendMemoProgramIfRequired(withTrailingAccounts(base, trailing), [
      params.userOutputTokenState,
      params.referralTokenAccountState,
    ]);
  };

  if (params.userInputTokenState && params.cpiGuardDelegate) {
    return wrapWithCpiGuardIfRequired(
      [
        {
          sourceAccount: params.userInputToken,
          sourceAccountState: params.userInputTokenState,
          mint: params.inputTokenMint,
          decimals: params.inputTokenDecimals,
          amount: params.amountIn,
          owner: params.payer,
        },
      ],
      params.cpiGuardDelegate,
      buildSingle,
    );
  }
  return [buildSingle(null)];
}

export interface SwapBaseOutSdkParams {
  readonly payer: TransactionSigner | Address;
  readonly poolState: Address;
  readonly userInputToken: Address;
  readonly userOutputToken: Address;
  readonly inputVault: Address;
  readonly outputVault: Address;
  readonly inputTokenProgram: Address;
  readonly outputTokenProgram: Address;
  readonly inputTokenMint: Address;
  readonly outputTokenMint: Address;
  readonly inputTokenDecimals: number;
  readonly maximumAmountIn: bigint;
  readonly amountOut: bigint;
  readonly referralTokenAccount?: Address;
  readonly hookInExtraAccounts?: readonly AccountMeta[];
  readonly hookOutExtraAccounts?: readonly AccountMeta[];
  readonly userInputTokenState?: TokenAccountStateInput;
  readonly userOutputTokenState?: TokenAccountStateInput;
  readonly referralTokenAccountState?: TokenAccountStateInput;
  readonly cpiGuardDelegate?: TransactionSigner | Address;
  readonly programAddress?: Address;
}

export async function buildSwapBaseOutInstructions(
  params: SwapBaseOutSdkParams,
): Promise<readonly Instruction[]> {
  const programAddress =
    params.programAddress ?? UNIVERSAL_AMM_PROGRAM_ADDRESS;
  const [[poolAuthority], [eventAuthority]] = await Promise.all([
    derivePoolAuthorityPda(params.poolState, programAddress),
    deriveEventAuthorityPda(programAddress),
  ]);
  const hookIn = params.hookInExtraAccounts ?? [];
  const hookOut = params.hookOutExtraAccounts ?? [];
  const hasReferral = params.referralTokenAccount ? 1 : 0;

  const buildSingle = (authority: TransactionSigner | Address | null) => {
    const base = getSwapBaseOutInstruction(
      {
        payer: toSignerInput(authority ?? params.payer),
        poolAuthority,
        poolState: params.poolState,
        userInputToken: params.userInputToken,
        userOutputToken: params.userOutputToken,
        inputVault: params.inputVault,
        outputVault: params.outputVault,
        inputTokenProgram: params.inputTokenProgram,
        outputTokenProgram: params.outputTokenProgram,
        inputTokenMint: params.inputTokenMint,
        outputTokenMint: params.outputTokenMint,
        eventAuthority,
        program: programAddress,
        hasReferral,
        hookInAccountsLen: hookIn.length,
        hookOutAccountsLen: hookOut.length,
        maximumAmountIn: params.maximumAmountIn,
        amountOut: params.amountOut,
      },
      { programAddress },
    );
    const trailing: AccountMeta[] = [];
    if (params.referralTokenAccount) {
      trailing.push({
        address: params.referralTokenAccount,
        role: AccountRole.WRITABLE,
      });
    }
    trailing.push(...hookIn, ...hookOut);
    return appendMemoProgramIfRequired(withTrailingAccounts(base, trailing), [
      params.userOutputTokenState,
      params.referralTokenAccountState,
    ]);
  };

  if (params.userInputTokenState && params.cpiGuardDelegate) {
    return wrapWithCpiGuardIfRequired(
      [
        {
          sourceAccount: params.userInputToken,
          sourceAccountState: params.userInputTokenState,
          mint: params.inputTokenMint,
          decimals: params.inputTokenDecimals,
          amount: params.maximumAmountIn,
          owner: params.payer,
        },
      ],
      params.cpiGuardDelegate,
      buildSingle,
    );
  }
  return [buildSingle(null)];
}

const EMPTY_SPL_TOKEN_ACCOUNT = new Uint8Array(165);

export interface DepositSdkParams {
  readonly depositor: TransactionSigner | Address;
  readonly poolState: Address;
  readonly lpMint: Address;
  readonly userToken0: Address;
  readonly userToken1: Address;
  readonly userLpToken: Address;
  readonly token0Vault: Address;
  readonly token1Vault: Address;
  readonly token0Mint: Address;
  readonly token1Mint: Address;
  readonly token0Program: Address;
  readonly token1Program: Address;
  readonly mint0Decimals?: number;
  readonly mint1Decimals?: number;
  readonly lpTokenAmount: bigint;
  readonly maximumToken0Amount: bigint;
  readonly maximumToken1Amount: bigint;
  readonly poolOpenTime?: bigint;
  readonly currentUnixTimestamp?: bigint;
  readonly hook0ExtraAccounts?: readonly AccountMeta[];
  readonly hook1ExtraAccounts?: readonly AccountMeta[];
  readonly userToken0State?: TokenAccountStateInput;
  readonly userToken1State?: TokenAccountStateInput;
  readonly cpiGuardDelegate?: TransactionSigner | Address;
  readonly programAddress?: Address;
}

export async function buildDepositInstructions(
  params: DepositSdkParams,
): Promise<readonly Instruction[]> {
  const programAddress =
    params.programAddress ?? UNIVERSAL_AMM_PROGRAM_ADDRESS;
  const [[poolAuthority], [eventAuthority]] = await Promise.all([
    derivePoolAuthorityPda(params.poolState, programAddress),
    deriveEventAuthorityPda(programAddress),
  ]);
  const hook0 = params.hook0ExtraAccounts ?? [];
  const hook1 = params.hook1ExtraAccounts ?? [];

  const buildSingle = (authority: TransactionSigner | Address | null) =>
    withTrailingAccounts(
      getDepositInstruction(
        {
          depositor: toSignerInput(authority ?? params.depositor),
          poolAuthority,
          poolState: params.poolState,
          lpMint: params.lpMint,
          userToken0: params.userToken0,
          userToken1: params.userToken1,
          userLpToken: params.userLpToken,
          token0Vault: params.token0Vault,
          token1Vault: params.token1Vault,
          token0Mint: params.token0Mint,
          token1Mint: params.token1Mint,
          token0Program: params.token0Program,
          token1Program: params.token1Program,
          lpTokenProgram: SPL_TOKEN_PROGRAM_ID,
          eventAuthority,
          program: programAddress,
          hook0AccountsLen: hook0.length,
          hook1AccountsLen: hook1.length,
          lpTokenAmount: params.lpTokenAmount,
          maximumToken0Amount: params.maximumToken0Amount,
          maximumToken1Amount: params.maximumToken1Amount,
        },
        { programAddress },
      ),
      [...hook0, ...hook1],
    );

  if (
    params.cpiGuardDelegate &&
    (params.userToken0State || params.userToken1State)
  ) {
    const leg0Guarded = params.userToken0State
      ? sourceRequiresCpiGuardDelegate(params.userToken0State)
      : false;
    const leg1Guarded = params.userToken1State
      ? sourceRequiresCpiGuardDelegate(params.userToken1State)
      : false;

    if (leg0Guarded || leg1Guarded) {
      if (
        params.mint0Decimals === undefined ||
        params.mint1Decimals === undefined
      ) {
        throw new Error(
          "mint0Decimals and mint1Decimals are required when CpiGuard delegation is enabled on deposit",
        );
      }
      if (
        !Number.isInteger(params.mint0Decimals) ||
        params.mint0Decimals < 0 ||
        params.mint0Decimals > 255 ||
        !Number.isInteger(params.mint1Decimals) ||
        params.mint1Decimals < 0 ||
        params.mint1Decimals > 255
      ) {
        throw new Error(
          `Invalid mint decimals (${params.mint0Decimals}, ${params.mint1Decimals}) for CpiGuard ApproveChecked`,
        );
      }
      if (
        params.poolOpenTime !== undefined &&
        params.currentUnixTimestamp !== undefined
      ) {
        const delegateAddr = signerAddress(params.cpiGuardDelegate);
        const depositorAddr = signerAddress(params.depositor);
        if (
          delegateAddr !== depositorAddr &&
          params.currentUnixTimestamp < params.poolOpenTime
        ) {
          throw new Error(
            `PoolNotYetOpen (6007): pre-open deposit (currentUnixTimestamp=${params.currentUnixTimestamp} < poolOpenTime=${params.poolOpenTime}) forbids non-creator delegate ${delegateAddr} != depositor ${depositorAddr}`,
          );
        }
      }

      const leg0State: TokenAccountStateInput = params.userToken0State
        ? {
            data: params.userToken0State.data,
            ownerProgram: params.token0Program,
          }
        : {
            data: EMPTY_SPL_TOKEN_ACCOUNT,
            ownerProgram: params.token0Program,
          };
      const leg1State: TokenAccountStateInput = params.userToken1State
        ? {
            data: params.userToken1State.data,
            ownerProgram: params.token1Program,
          }
        : {
            data: EMPTY_SPL_TOKEN_ACCOUNT,
            ownerProgram: params.token1Program,
          };

      const legs: readonly CpiGuardLeg[] = [
        {
          sourceAccount: params.userToken0,
          sourceAccountState: leg0State,
          mint: params.token0Mint,
          decimals: params.mint0Decimals,
          amount: params.maximumToken0Amount,
          owner: params.depositor,
        },
        {
          sourceAccount: params.userToken1,
          sourceAccountState: leg1State,
          mint: params.token1Mint,
          decimals: params.mint1Decimals,
          amount: params.maximumToken1Amount,
          owner: params.depositor,
        },
      ];
      return wrapWithCpiGuardIfRequired(
        legs,
        params.cpiGuardDelegate,
        buildSingle,
      );
    }
  }

  return [buildSingle(null)];
}

export interface WithdrawSdkParams {
  readonly withdrawer: TransactionSigner | Address;
  readonly poolState: Address;
  readonly lpMint: Address;
  readonly userToken0: Address;
  readonly userToken1: Address;
  readonly userLpToken: Address;
  readonly token0Vault: Address;
  readonly token1Vault: Address;
  readonly token0Mint: Address;
  readonly token1Mint: Address;
  readonly token0Program: Address;
  readonly token1Program: Address;
  readonly lpTokenAmount: bigint;
  readonly minimumToken0Amount: bigint;
  readonly minimumToken1Amount: bigint;
  readonly hook0ExtraAccounts?: readonly AccountMeta[];
  readonly hook1ExtraAccounts?: readonly AccountMeta[];
  readonly userToken0State?: TokenAccountStateInput;
  readonly userToken1State?: TokenAccountStateInput;
  readonly programAddress?: Address;
}

export async function buildWithdrawInstruction(
  params: WithdrawSdkParams,
): Promise<Instruction> {
  const programAddress =
    params.programAddress ?? UNIVERSAL_AMM_PROGRAM_ADDRESS;
  const [[poolAuthority], [eventAuthority]] = await Promise.all([
    derivePoolAuthorityPda(params.poolState, programAddress),
    deriveEventAuthorityPda(programAddress),
  ]);
  const hook0 = params.hook0ExtraAccounts ?? [];
  const hook1 = params.hook1ExtraAccounts ?? [];

  const ix = withTrailingAccounts(
    getWithdrawInstruction(
      {
        withdrawer: toSignerInput(params.withdrawer),
        poolAuthority,
        poolState: params.poolState,
        lpMint: params.lpMint,
        userToken0: params.userToken0,
        userToken1: params.userToken1,
        userLpToken: params.userLpToken,
        token0Vault: params.token0Vault,
        token1Vault: params.token1Vault,
        token0Mint: params.token0Mint,
        token1Mint: params.token1Mint,
        token0Program: params.token0Program,
        token1Program: params.token1Program,
        lpTokenProgram: SPL_TOKEN_PROGRAM_ID,
        eventAuthority,
        program: programAddress,
        hook0AccountsLen: hook0.length,
        hook1AccountsLen: hook1.length,
        lpTokenAmount: params.lpTokenAmount,
        minimumToken0Amount: params.minimumToken0Amount,
        minimumToken1Amount: params.minimumToken1Amount,
      },
      { programAddress },
    ),
    [...hook0, ...hook1],
  );

  return appendMemoProgramIfRequired(ix, [
    params.userToken0State,
    params.userToken1State,
  ]);
}

export interface ZapInSdkParams {
  readonly user: TransactionSigner | Address;
  readonly poolState: Address;
  readonly lpMint: Address;
  readonly userToken: Address;
  readonly userLpToken: Address;
  readonly token0Vault: Address;
  readonly token1Vault: Address;
  readonly tokenMint: Address;
  readonly tokenProgram: Address;
  readonly tokenDecimals?: number;
  readonly inputSide: 0 | 1;
  readonly amountIn: bigint;
  readonly minimumLpOut: bigint;
  readonly userTokenState?: TokenAccountStateInput;
  readonly cpiGuardDelegate?: TransactionSigner | Address;
  readonly programAddress?: Address;
}

export async function buildZapInInstructions(
  params: ZapInSdkParams,
): Promise<readonly Instruction[]> {
  const programAddress =
    params.programAddress ?? UNIVERSAL_AMM_PROGRAM_ADDRESS;
  const [[poolAuthority], [eventAuthority]] = await Promise.all([
    derivePoolAuthorityPda(params.poolState, programAddress),
    deriveEventAuthorityPda(programAddress),
  ]);

  const buildSingle = (authority: TransactionSigner | Address | null) =>
    getZapInInstruction(
      {
        user: toSignerInput(authority ?? params.user),
        poolAuthority,
        poolState: params.poolState,
        lpMint: params.lpMint,
        userToken: params.userToken,
        userLpToken: params.userLpToken,
        token0Vault: params.token0Vault,
        token1Vault: params.token1Vault,
        tokenMint: params.tokenMint,
        tokenProgram: params.tokenProgram,
        lpTokenProgram: SPL_TOKEN_PROGRAM_ID,
        eventAuthority,
        program: programAddress,
        inputSide: params.inputSide,
        amountIn: params.amountIn,
        minimumLpOut: params.minimumLpOut,
      },
      { programAddress },
    );

  if (params.userTokenState && params.cpiGuardDelegate) {
    return wrapWithCpiGuardIfRequired(
      [
        {
          sourceAccount: params.userToken,
          sourceAccountState: params.userTokenState,
          mint: params.tokenMint,
          decimals: params.tokenDecimals ?? 9,
          amount: params.amountIn,
          owner: params.user,
        },
      ],
      params.cpiGuardDelegate,
      buildSingle,
    );
  }
  return [buildSingle(null)];
}

export interface ZapOutSdkParams {
  readonly user: TransactionSigner | Address;
  readonly poolState: Address;
  readonly lpMint: Address;
  readonly userToken: Address;
  readonly userLpToken: Address;
  readonly token0Vault: Address;
  readonly token1Vault: Address;
  readonly tokenMint: Address;
  readonly tokenProgram: Address;
  readonly outputSide: 0 | 1;
  readonly lpTokenAmount: bigint;
  readonly minimumAmountOut: bigint;
  readonly userTokenState?: TokenAccountStateInput;
  readonly programAddress?: Address;
}

export async function buildZapOutInstruction(
  params: ZapOutSdkParams,
): Promise<Instruction> {
  const programAddress =
    params.programAddress ?? UNIVERSAL_AMM_PROGRAM_ADDRESS;
  const [[poolAuthority], [eventAuthority]] = await Promise.all([
    derivePoolAuthorityPda(params.poolState, programAddress),
    deriveEventAuthorityPda(programAddress),
  ]);

  const ix = getZapOutInstruction(
    {
      user: toSignerInput(params.user),
      poolAuthority,
      poolState: params.poolState,
      lpMint: params.lpMint,
      userToken: params.userToken,
      userLpToken: params.userLpToken,
      token0Vault: params.token0Vault,
      token1Vault: params.token1Vault,
      tokenMint: params.tokenMint,
      tokenProgram: params.tokenProgram,
      lpTokenProgram: SPL_TOKEN_PROGRAM_ID,
      eventAuthority,
      program: programAddress,
      outputSide: params.outputSide,
      lpTokenAmount: params.lpTokenAmount,
      minimumAmountOut: params.minimumAmountOut,
    },
    { programAddress },
  );

  return appendMemoProgramIfRequired(ix, [params.userTokenState]);
}

export interface LockLpSdkParams {
  readonly locker: TransactionSigner | Address;
  readonly poolState: Address;
  readonly feeKeyMint: TransactionSigner | Address;
  readonly feeKeyTokenAccount: Address;
  readonly userLpToken: Address;
  readonly lpMint: Address;
  readonly nftTokenProgram?: Address;
  readonly lockMode: 0 | 1;
  readonly lpAmount: bigint;
  readonly cliffTimestamp: bigint;
  readonly endTimestamp: bigint;
  readonly vestingBeneficiary: Address;
  readonly clmmPosition?: Address;
  readonly escrowProgramAddress?: Address;
}

export async function buildLockLpInstruction(
  params: LockLpSdkParams,
): Promise<Instruction> {
  const escrowProgram =
    params.escrowProgramAddress ?? LP_ESCROW_PROGRAM_ADDRESS;
  const feeKeyMintAddr = signerAddress(params.feeKeyMint);
  const [lpEscrow] = await deriveLpEscrowPda(
    params.poolState,
    feeKeyMintAddr,
    escrowProgram,
  );
  const [[escrowLpVault], [eventAuthority]] = await Promise.all([
    deriveEscrowLpVaultPda(lpEscrow, escrowProgram),
    deriveEventAuthorityPda(escrowProgram),
  ]);

  const base = getLockLpInstruction(
    {
      locker: toSignerInput(params.locker),
      poolState: params.poolState,
      lpEscrow,
      feeKeyMint: toSignerInput(params.feeKeyMint),
      feeKeyTokenAccount: params.feeKeyTokenAccount,
      userLpToken: params.userLpToken,
      escrowLpVault,
      lpMint: params.lpMint,
      lpTokenProgram: SPL_TOKEN_PROGRAM_ID,
      nftTokenProgram: params.nftTokenProgram ?? SPL_TOKEN_PROGRAM_ID,
      systemProgram: SYSTEM_PROGRAM_ID,
      eventAuthority,
      program: escrowProgram,
      lockMode: params.lockMode,
      lpAmount: params.lpAmount,
      cliffTimestamp: params.cliffTimestamp,
      endTimestamp: params.endTimestamp,
      vestingBeneficiary: params.vestingBeneficiary,
    },
    { programAddress: escrowProgram },
  );

  if (params.clmmPosition) {
    return withTrailingAccounts(base, [
      { address: params.clmmPosition, role: AccountRole.READONLY },
    ]);
  }
  return base;
}

export interface ClaimLockedFeeSdkParams {
  readonly feeKeyHolder: TransactionSigner | Address;
  readonly feeKeyTokenAccount: Address;
  readonly poolState: Address;
  readonly lpEscrow: Address;
  readonly escrowLpVault: Address;
  readonly lpMint: Address;
  readonly recipientToken0: Address;
  readonly recipientToken1: Address;
  readonly token0Vault: Address;
  readonly token1Vault: Address;
  readonly token0Mint: Address;
  readonly token1Mint: Address;
  readonly token0Program: Address;
  readonly token1Program: Address;
  readonly maxLpFeeShares: bigint;
  readonly hook0ExtraAccounts?: readonly AccountMeta[];
  readonly hook1ExtraAccounts?: readonly AccountMeta[];
  readonly recipientToken0State?: TokenAccountStateInput;
  readonly recipientToken1State?: TokenAccountStateInput;
  readonly universalAmmProgramAddress?: Address;
  readonly escrowProgramAddress?: Address;
}

export async function buildClaimLockedFeeInstruction(
  params: ClaimLockedFeeSdkParams,
): Promise<Instruction> {
  const ammProgram =
    params.universalAmmProgramAddress ?? UNIVERSAL_AMM_PROGRAM_ADDRESS;
  const escrowProgram =
    params.escrowProgramAddress ?? LP_ESCROW_PROGRAM_ADDRESS;
  const [[poolAuthority], [eventAuthority]] = await Promise.all([
    derivePoolAuthorityPda(params.poolState, ammProgram),
    deriveEventAuthorityPda(ammProgram),
  ]);
  const hook0 = params.hook0ExtraAccounts ?? [];
  const hook1 = params.hook1ExtraAccounts ?? [];

  const ix = withTrailingAccounts(
    getClaimLockedFeeInstruction(
      {
        feeKeyHolder: toSignerInput(params.feeKeyHolder),
        feeKeyTokenAccount: params.feeKeyTokenAccount,
        poolAuthority,
        poolState: params.poolState,
        lpEscrow: params.lpEscrow,
        escrowLpVault: params.escrowLpVault,
        lpMint: params.lpMint,
        recipientToken0: params.recipientToken0,
        recipientToken1: params.recipientToken1,
        token0Vault: params.token0Vault,
        token1Vault: params.token1Vault,
        token0Mint: params.token0Mint,
        token1Mint: params.token1Mint,
        token0Program: params.token0Program,
        token1Program: params.token1Program,
        lpTokenProgram: SPL_TOKEN_PROGRAM_ID,
        eventAuthority,
        universalAmmProgram: ammProgram,
        hook0AccountsLen: hook0.length,
        hook1AccountsLen: hook1.length,
        maxLpFeeShares: params.maxLpFeeShares,
      },
      { programAddress: escrowProgram },
    ),
    [...hook0, ...hook1],
  );

  return appendMemoProgramIfRequired(ix, [
    params.recipientToken0State,
    params.recipientToken1State,
  ]);
}

export interface UnlockVestedLpSdkParams {
  readonly vestingBeneficiary: TransactionSigner | Address;
  readonly poolState: Address;
  readonly lpEscrow: Address;
  readonly escrowLpVault: Address;
  readonly beneficiaryLpToken: Address;
  readonly lpMint: Address;
  readonly maxUnlockLp: bigint;
  readonly escrowProgramAddress?: Address;
}

export async function buildUnlockVestedLpInstruction(
  params: UnlockVestedLpSdkParams,
): Promise<Instruction> {
  const escrowProgram =
    params.escrowProgramAddress ?? LP_ESCROW_PROGRAM_ADDRESS;
  const [eventAuthority] = await deriveEventAuthorityPda(escrowProgram);

  return getUnlockVestedLpInstruction(
    {
      vestingBeneficiary: toSignerInput(params.vestingBeneficiary),
      poolState: params.poolState,
      lpEscrow: params.lpEscrow,
      escrowLpVault: params.escrowLpVault,
      beneficiaryLpToken: params.beneficiaryLpToken,
      lpMint: params.lpMint,
      lpTokenProgram: SPL_TOKEN_PROGRAM_ID,
      eventAuthority,
      program: escrowProgram,
      maxUnlockLp: params.maxUnlockLp,
    },
    { programAddress: escrowProgram },
  );
}

export interface CollectProtocolAndFundFeesSdkParams {
  readonly opsAuthority: TransactionSigner | Address;
  readonly ammConfig: Address;
  readonly poolState: Address;
  readonly token0Vault: Address;
  readonly token1Vault: Address;
  readonly protocolRecipientToken0: Address;
  readonly protocolRecipientToken1: Address;
  readonly fundRecipientToken0: Address;
  readonly fundRecipientToken1: Address;
  readonly token0Mint: Address;
  readonly token1Mint: Address;
  readonly token0Program: Address;
  readonly token1Program: Address;
  readonly claimTarget: 0 | 1 | 2;
  readonly maxAmount0: bigint;
  readonly maxAmount1: bigint;
  readonly hook0ExtraAccounts?: readonly AccountMeta[];
  readonly hook1ExtraAccounts?: readonly AccountMeta[];
  readonly protocolRecipientToken0State?: TokenAccountStateInput;
  readonly protocolRecipientToken1State?: TokenAccountStateInput;
  readonly fundRecipientToken0State?: TokenAccountStateInput;
  readonly fundRecipientToken1State?: TokenAccountStateInput;
  readonly programAddress?: Address;
}

export async function buildCollectProtocolAndFundFeesInstruction(
  params: CollectProtocolAndFundFeesSdkParams,
): Promise<Instruction> {
  const programAddress =
    params.programAddress ?? UNIVERSAL_AMM_PROGRAM_ADDRESS;
  const [[poolAuthority], [eventAuthority]] = await Promise.all([
    derivePoolAuthorityPda(params.poolState, programAddress),
    deriveEventAuthorityPda(programAddress),
  ]);
  const hook0 = params.hook0ExtraAccounts ?? [];
  const hook1 = params.hook1ExtraAccounts ?? [];

  const ix = withTrailingAccounts(
    getCollectProtocolAndFundFeesInstruction(
      {
        opsAuthority: toSignerInput(params.opsAuthority),
        ammConfig: params.ammConfig,
        poolAuthority,
        poolState: params.poolState,
        token0Vault: params.token0Vault,
        token1Vault: params.token1Vault,
        protocolRecipientToken0: params.protocolRecipientToken0,
        protocolRecipientToken1: params.protocolRecipientToken1,
        fundRecipientToken0: params.fundRecipientToken0,
        fundRecipientToken1: params.fundRecipientToken1,
        token0Mint: params.token0Mint,
        token1Mint: params.token1Mint,
        token0Program: params.token0Program,
        token1Program: params.token1Program,
        eventAuthority,
        program: programAddress,
        claimTarget: params.claimTarget,
        hook0AccountsLen: hook0.length,
        hook1AccountsLen: hook1.length,
        maxAmount0: params.maxAmount0,
        maxAmount1: params.maxAmount1,
      },
      { programAddress },
    ),
    [...hook0, ...hook1],
  );

  return appendMemoProgramIfRequired(ix, [
    params.protocolRecipientToken0State,
    params.protocolRecipientToken1State,
    params.fundRecipientToken0State,
    params.fundRecipientToken1State,
  ]);
}

export interface CollectCreatorFeeSdkParams {
  readonly crank: TransactionSigner | Address;
  readonly poolState: Address;
  readonly token0Vault: Address;
  readonly token1Vault: Address;
  readonly creatorToken0: Address;
  readonly creatorToken1: Address;
  readonly token0Mint: Address;
  readonly token1Mint: Address;
  readonly token0Program: Address;
  readonly token1Program: Address;
  readonly hook0ExtraAccounts?: readonly AccountMeta[];
  readonly hook1ExtraAccounts?: readonly AccountMeta[];
  readonly creatorToken0State?: TokenAccountStateInput;
  readonly creatorToken1State?: TokenAccountStateInput;
  readonly programAddress?: Address;
}

export async function buildCollectCreatorFeePermissionlessInstruction(
  params: CollectCreatorFeeSdkParams,
): Promise<Instruction> {
  const programAddress =
    params.programAddress ?? UNIVERSAL_AMM_PROGRAM_ADDRESS;
  const [[poolAuthority], [eventAuthority]] = await Promise.all([
    derivePoolAuthorityPda(params.poolState, programAddress),
    deriveEventAuthorityPda(programAddress),
  ]);
  const hook0 = params.hook0ExtraAccounts ?? [];
  const hook1 = params.hook1ExtraAccounts ?? [];

  const ix = withTrailingAccounts(
    getCollectCreatorFeePermissionlessInstruction(
      {
        crank: toSignerInput(params.crank),
        poolAuthority,
        poolState: params.poolState,
        token0Vault: params.token0Vault,
        token1Vault: params.token1Vault,
        creatorToken0: params.creatorToken0,
        creatorToken1: params.creatorToken1,
        token0Mint: params.token0Mint,
        token1Mint: params.token1Mint,
        token0Program: params.token0Program,
        token1Program: params.token1Program,
        eventAuthority,
        program: programAddress,
        hook0AccountsLen: hook0.length,
        hook1AccountsLen: hook1.length,
      },
      { programAddress },
    ),
    [...hook0, ...hook1],
  );

  return appendMemoProgramIfRequired(ix, [
    params.creatorToken0State,
    params.creatorToken1State,
  ]);
}

export {
  getCleanupUnactivatedPoolInstruction,
  getCollectEscrowExcessLamportsInstruction,
  getCollectExcessLamportsInstruction,
  getInitializeAmmConfigInstruction,
  getUpdatePoolStatusInstruction,
};

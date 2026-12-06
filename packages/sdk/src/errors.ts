import {
  getUniversalAmmErrorMessage,
  type UniversalAmmError,
} from "./generated/index.js";

export interface DecodedProtocolError {
  readonly code: number;
  readonly message: string;
}

/**
 * Decodes any numeric custom program error code (`6000..=6077`) emitted by
 * `universal-amm` or `lp-escrow`.
 */
export function decodeProtocolErrorCode(
  code: number,
): DecodedProtocolError | null {
  try {
    const message = getUniversalAmmErrorMessage(code as UniversalAmmError);
    if (!message) {
      return null;
    }
    return { code, message };
  } catch {
    return null;
  }
}

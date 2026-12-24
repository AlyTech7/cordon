export class VaultError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "VaultError";
    this.code = code;
  }
}

export class VaultKeyError extends VaultError {
  constructor(message: string) {
    super("VAULT_KEY_INVALID", message);
    this.name = "VaultKeyError";
  }
}

export class VaultIntegrityError extends VaultError {
  constructor(message: string) {
    super("VAULT_INTEGRITY_FAILURE", message);
    this.name = "VaultIntegrityError";
  }
}

export class VaultAuthorizationError extends VaultError {
  constructor(message: string) {
    super("VAULT_UNAUTHORIZED_REHYDRATION", message);
    this.name = "VaultAuthorizationError";
  }
}

export class VaultTokenNotFoundError extends VaultError {
  constructor(token: string) {
    super("VAULT_TOKEN_NOT_FOUND", `Token is missing or expired: ${token}`);
    this.name = "VaultTokenNotFoundError";
  }
}

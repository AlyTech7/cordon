export class CircuitBreaker {
  private failures = 0;
  private openedAt = 0;

  constructor(
    private readonly threshold: number,
    private readonly cooldownMs: number,
  ) {}

  allow(): boolean {
    if (this.failures < this.threshold) {
      return true;
    }
    if (Date.now() - this.openedAt >= this.cooldownMs) {
      this.failures = this.threshold - 1;
      return true;
    }
    return false;
  }

  success(): void {
    this.failures = 0;
    this.openedAt = 0;
  }

  failure(): void {
    this.failures += 1;
    if (this.failures >= this.threshold) {
      this.openedAt = Date.now();
    }
  }
}

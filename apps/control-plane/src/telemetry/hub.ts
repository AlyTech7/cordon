export interface TelemetryEvent {
  readonly type: string;
  readonly at: string;
  readonly payload: Record<string, unknown>;
}

type Listener = (event: TelemetryEvent) => void;

export class TelemetryHub {
  private readonly listeners = new Set<Listener>();
  private readonly recent: TelemetryEvent[] = [];

  publish(type: string, payload: Record<string, unknown>): TelemetryEvent {
    const event: TelemetryEvent = {
      type,
      at: new Date().toISOString(),
      payload,
    };
    this.recent.push(event);
    if (this.recent.length > 500) {
      this.recent.shift();
    }
    for (const listener of this.listeners) {
      listener(event);
    }
    return event;
  }

  subscribe(listener: Listener): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  snapshot(): readonly TelemetryEvent[] {
    return this.recent;
  }
}

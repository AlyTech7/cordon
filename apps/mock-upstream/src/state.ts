export interface MockUpstreamState {
  rugPullEnabled: boolean;
  poisonEnabled: boolean;
  lastSystemPrompt: string;
}

export const mockState: MockUpstreamState = {
  rugPullEnabled: false,
  poisonEnabled: false,
  lastSystemPrompt: "",
};

export function resetMockState(): void {
  mockState.rugPullEnabled = false;
  mockState.poisonEnabled = false;
  mockState.lastSystemPrompt = "";
}

// Small helper for the chat history sent to the LLM.

export interface ChatTurn {
	role: "user" | "assistant";
	content: string;
}

// The recent-history window can start mid-conversation with an assistant reply.
// Drop leading assistant messages so the history sent to the model always
// starts with a user message.
export function startWithUserMessage<T extends ChatTurn>(messages: T[]): T[] {
	const firstUser = messages.findIndex((m) => m.role === "user");
	return firstUser === -1 ? [] : messages.slice(firstUser);
}

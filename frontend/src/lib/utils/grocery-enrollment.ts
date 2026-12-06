import type { GroceryEnrollmentHandoff } from '#lib/types/user.type.ts';

const key = 'grocery-enrollment-authorization';
const age = 10 * 60 * 1000;

type Handoff = {
	authorize: string;
	userId: string;
	expires: number;
	passkeyRegistered: boolean;
	approved: GroceryEnrollmentHandoff;
};

export function groceryEnrollmentPath(
	value: string | null,
	origin: string,
	approved: GroceryEnrollmentHandoff | undefined
): string | null {
	if (!approved || !value || !value.startsWith('/authorize?')) return null;
	const url = new URL(value, origin);
	const params = url.searchParams;
	if (url.origin !== origin || url.pathname !== '/authorize' || url.hash) return null;
	for (const name of [
		'client_id',
		'redirect_uri',
		'response_type',
		'code_challenge',
		'code_challenge_method',
		'state',
		'nonce'
	]) {
		if (params.getAll(name).length !== 1 || !params.get(name)) return null;
	}
	if (
		params.get('client_id') !== approved.clientId ||
		params.get('redirect_uri') !== approved.callback
	)
		return null;
	if (params.get('response_type') !== 'code' || params.get('code_challenge_method') !== 'S256')
		return null;
	return url.pathname + url.search;
}

export function storeGroceryEnrollment(
	authorize: string,
	userId: string,
	approved: GroceryEnrollmentHandoff
) {
	const pending: Handoff = {
		authorize,
		userId,
		expires: Date.now() + age,
		passkeyRegistered: false,
		approved
	};
	sessionStorage.setItem(key, JSON.stringify(pending));
}

export function readGroceryEnrollment(userId: string | undefined): Handoff | null {
	const serialized = sessionStorage.getItem(key);
	if (!serialized || !userId) return null;
	try {
		const pending = JSON.parse(serialized) as Handoff;
		if (pending.userId === userId && pending.expires > Date.now()) {
			const authorize = groceryEnrollmentPath(pending.authorize, location.origin, pending.approved);
			if (authorize) return { ...pending, authorize };
		}
	} catch {
		clearGroceryEnrollment();
		return null;
	}
	clearGroceryEnrollment();
	return null;
}

export function noteGroceryPasskeyRegistration(userId: string) {
	const pending = readGroceryEnrollment(userId);
	if (pending) sessionStorage.setItem(key, JSON.stringify({ ...pending, passkeyRegistered: true }));
}

export function clearGroceryEnrollment() {
	sessionStorage.removeItem(key);
}

<script lang="ts">
	import { afterNavigate, goto, replaceState } from '$app/navigation';
	import SignInWrapper from '#lib/components/login-wrapper.svelte';
	import { Button } from '#lib/components/ui/button/index.ts';
	import * as InputOTP from '#lib/components/ui/input-otp/index.js';
	import Input from '#lib/components/ui/input/input.svelte';
	import { m } from '#lib/paraglide/messages.js';
	import UserService from '#lib/services/user-service.ts';
	import appConfigStore from '#lib/stores/application-configuration-store.ts';
	import userStore from '#lib/stores/user-store.js';
	import { getAxiosErrorMessage } from '#lib/utils/error-util.ts';
	import { preventDefault } from '#lib/utils/event-util.ts';
	import { groceryEnrollmentPath, storeGroceryEnrollment } from '#lib/utils/grocery-enrollment.ts';
	import { onMount } from 'svelte';
	import LoginLogoErrorSuccessIndicator from '../../components/login-logo-error-success-indicator.svelte';

	let { data } = $props();
	let code = $state('');
	let isLoading = $state(false);
	let error: string | undefined = $state();
	let backHref = $state('/login/alternative');
	const shortCodeLength = 6;
	const longCodeLength = 12;

	let longCodeRequested = $state(
		code.length > shortCodeLength || !$appConfigStore.emailOneTimeAccessAsUnauthenticatedEnabled
	);
	let next = $state(data.redirect);
	let enrollmentTarget: string | null = null;
	let codeComplete = $derived(
		longCodeRequested ? code.length === longCodeLength : code.length === shortCodeLength
	);

	const userService = new UserService();

	// If the previous page is a Pocket ID page, go back there instead of the generic alternative login page
	afterNavigate((e) => {
		if (e.from?.url?.pathname && !e.shallow) {
			backHref = e.from.url.pathname + e.from.url.search;
		}
	});

	async function authenticate() {
		if (!code?.trim()) return;
		if (!codeComplete) return;
		isLoading = true;
		try {
			const user = await userService.exchangeOneTimeAccessToken(code);
			const enrollmentAuthorize = groceryEnrollmentPath(
				enrollmentTarget,
				location.origin,
				user.groceryEnrollment
			);
			if (enrollmentAuthorize && user.groceryEnrollment) {
				storeGroceryEnrollment(enrollmentAuthorize, user.id, user.groceryEnrollment);
				window.location.replace('/signup/add-passkey');
				return;
			}
			await userStore.setUser(user);

			try {
				await goto(next);
			} catch {
				error = m.invalid_redirect_url();
			}
		} catch (e) {
			error = getAxiosErrorMessage(e);
		}

		isLoading = false;
	}

	onMount(() => {
		const fragment = new URLSearchParams(location.hash.slice(1));
		code = fragment.get('code') ?? '';
		next = fragment.get('redirect') || data.redirect;
		enrollmentTarget = fragment.get('enrollment');
		if (code.length === longCodeLength) longCodeRequested = true;
		if (code) {
			replaceState(location.pathname + location.search, {});
			authenticate();
		}
	});
</script>

<svelte:head>
	<title>{m.login_code()}</title>
</svelte:head>

<SignInWrapper>
	<div class="flex justify-center">
		<LoginLogoErrorSuccessIndicator error={!!error} />
	</div>
	<h1 class="font-gloock mt-5 text-4xl font-bold">{m.login_code()}</h1>
	{#if error}
		<p class="text-muted-foreground mt-2">
			{error}. {m.please_try_again()}
		</p>
	{:else}
		<p class="text-muted-foreground mt-2">{m.enter_the_code_you_received_to_sign_in()}</p>
	{/if}
	<form onsubmit={preventDefault(authenticate)} class="mt-8 flex w-full flex-col items-center">
		<div class="flex w-full flex-col items-center justify-center">
			{#if longCodeRequested}
				<Input
					id="Code"
					class="w-[80%]"
					placeholder={m.code()}
					aria-label={m.code()}
					bind:value={code}
					autofocus
					type="text"
				/>
			{:else}
				<InputOTP.Root maxlength={shortCodeLength} bind:value={code} autofocus>
					{#snippet children({ cells })}
						<InputOTP.Group>
							{#each cells as cell (cell)}
								<InputOTP.Slot {cell} />
							{/each}
						</InputOTP.Group>
					{/snippet}
				</InputOTP.Root>
			{/if}
			{#if !longCodeRequested}
				<div class="flex justify-center">
					<Button
						class="text-muted-foreground mt-2 text-xs"
						size="sm"
						variant="ghost"
						type="button"
						onclick={() => (longCodeRequested = true)}
					>
						{m.i_have_a_longer_code()}
					</Button>
				</div>
			{/if}
		</div>
		<div class="flex w-full max-w-[450px] gap-4 pt-7">
			<Button class="flex-1" variant="secondary" href={backHref}>
				{m.go_back()}
			</Button>
			<Button class="flex-1" type="submit" disabled={!codeComplete} {isLoading}>
				{m.submit()}
			</Button>
		</div>
	</form>
</SignInWrapper>

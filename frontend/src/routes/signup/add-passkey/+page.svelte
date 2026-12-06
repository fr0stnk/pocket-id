<script lang="ts">
	import { openConfirmDialog } from '#lib/components/confirm-dialog/index.ts';
	import SignInWrapper from '#lib/components/login-wrapper.svelte';
	import { Button } from '#lib/components/ui/button/index.ts';
	import { m } from '#lib/paraglide/messages.js';
	import WebAuthnService from '#lib/services/webauthn-service.ts';
	import { getWebauthnErrorMessage } from '#lib/utils/error-util.ts';
	import { tryCatch } from '#lib/utils/try-catch-util.ts';
	import { goto } from '$app/navigation';
	import { startAuthentication, startRegistration } from '@simplewebauthn/browser';
	import { onMount } from 'svelte';
	import { get } from 'svelte/store';
	import userStore from '#lib/stores/user-store.js';
	import {
		clearGroceryEnrollment,
		noteGroceryPasskeyRegistration,
		readGroceryEnrollment
	} from '#lib/utils/grocery-enrollment.ts';
	import { fade } from 'svelte/transition';
	import LoginLogoErrorSuccessIndicator from '../../login/components/login-logo-error-success-indicator.svelte';

	const webauthnService = new WebAuthnService();

	let isLoading = $state(false);
	let error: string | undefined = $state();
	let enrollment = $state<string | null>(null);
	let passkeyAdded = $state(false);
	onMount(() => {
		return userStore.subscribe((user) => {
			const pending = readGroceryEnrollment(user?.id);
			enrollment = pending?.authorize ?? null;
			passkeyAdded = pending?.passkeyRegistered ?? false;
		});
	});

	async function finishGroceryEnrollment() {
		const authorize = enrollment;
		const expectedUserId = get(userStore)?.id;
		if (!authorize || !expectedUserId) return;
		isLoading = true;
		error = undefined;
		try {
			const options = await webauthnService.getLoginOptions();
			const assertion = await startAuthentication({ optionsJSON: options });
			const user = await webauthnService.finishLogin(assertion);
			if (user.id !== expectedUserId) {
				throw new Error(m.please_try_again());
			}
			clearGroceryEnrollment();
			window.location.replace(authorize);
		} catch (cause) {
			error = getWebauthnErrorMessage(cause);
			isLoading = false;
		}
	}

	async function createPasskeyAndContinue() {
		isLoading = true;
		error = undefined;

		const optsResult = await tryCatch(webauthnService.getRegistrationOptions());
		if (optsResult.error) {
			error = getWebauthnErrorMessage(optsResult.error);
			isLoading = false;
			return;
		}

		const attRespResult = await tryCatch(startRegistration({ optionsJSON: optsResult.data }));
		if (attRespResult.error) {
			error = getWebauthnErrorMessage(attRespResult.error);
			isLoading = false;
			return;
		}

		const finishResult = await tryCatch(webauthnService.finishRegistration(attRespResult.data));
		if (finishResult.error) {
			error = getWebauthnErrorMessage(finishResult.error);
			isLoading = false;
			return;
		}

		dismiss();
		if (enrollment) {
			const userId = get(userStore)?.id;
			if (userId) noteGroceryPasskeyRegistration(userId);
			passkeyAdded = true;
		} else goto('/settings/account');
		isLoading = false;
	}

	function skipForNow() {
		openConfirmDialog({
			title: m.skip_passkey_setup(),
			message: m.skip_passkey_setup_description(),
			confirm: {
				label: m.skip_for_now(),
				destructive: true,
				action: () => {
					dismiss();
					goto('/settings/account');
				}
			}
		});
	}

	function dismiss() {
		const inOneDay = Date.now() + 24 * 60 * 60 * 1000;
		localStorage.setItem('skip-passkey-setup-until', inOneDay.toString());
	}
</script>

<svelte:head>
	<title>{m.add_passkey()}</title>
</svelte:head>

<SignInWrapper>
	<div class="w-full text-center">
		<div class="flex justify-center">
			<LoginLogoErrorSuccessIndicator error={!!error} />
		</div>
		<h1 class="font-gloock mt-5 text-3xl font-bold sm:text-4xl">
			{m.setup_your_passkey()}
		</h1>
		<p class="text-muted-foreground mt-2" in:fade>
			{#if !error}
				{#if enrollment && passkeyAdded}
					Use your new passkey to return to Grocery.
				{:else}
					{m.create_a_passkey_to_securely_access_your_account()}
				{/if}
			{:else}
				{error}. {m.please_try_again()}
			{/if}
		</p>
		<div class="mt-10 flex w-full justify-between gap-2">
			{#if !enrollment}
				<Button variant="secondary" onclick={skipForNow} disabled={isLoading} class="flex-1">
					{m.skip_for_now()}
				</Button>
			{/if}
			{#if enrollment && passkeyAdded}
				<Button onclick={finishGroceryEnrollment} {isLoading} class="flex-1">Use passkey</Button>
			{:else}
				<Button onclick={createPasskeyAndContinue} {isLoading} class="flex-1">
					{m.add_passkey()}
				</Button>
			{/if}
		</div>
	</div>
</SignInWrapper>

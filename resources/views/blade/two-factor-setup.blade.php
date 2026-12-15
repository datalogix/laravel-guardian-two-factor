<x-guardian::card
    page="two-factor-setup"
    :title="__('Two-factor authentication')"
    :description="$enabled ? __('Two-factor authentication is enabled for your account.') : __('Two-factor authentication is disabled.')"
    wide
>
    @if ($secretUnreadable)
        <x-guardian::alert variant="danger">
            {{ __('We could not verify your two-factor secret. Please disable and set up two-factor authentication again.') }}
        </x-guardian::alert>
    @endif

    @if ($enabled)
        @if ($maskedPhone && ! $awaitingContinueAfterSetup)
            <section class="space-y-3">
                <p class="text-sm text-zinc-600 dark:text-zinc-400">
                    {{ __('The codes are sent by SMS to :phone.', ['phone' => $maskedPhone]) }}
                </p>

                {{-- An e-mail or SMS setup shows no secret, but is pending all the same. --}}
                @if ($pending)
                    <form wire:submit="enable" class="space-y-4">
                        <p class="text-sm text-zinc-600 dark:text-zinc-400">
                            {{ __('We sent a 6-digit verification code to the new number. Enter it below to use it.') }}
                        </p>
                        <x-guardian::field
                            :label="__('Verification code')"
                            name="code"
                            autocomplete="one-time-code"
                            inputmode="numeric"
                            autofocus
                        />
                        <x-guardian::button type="submit">{{ __('Use this number') }}</x-guardian::button>
                    </form>
                @else
                    <form wire:submit="changePhone" class="space-y-4">
                        <x-guardian::field
                            :label="__('New mobile number')"
                            name="phone"
                            type="tel"
                            autocomplete="tel"
                        />
                        <x-guardian::button
                            type="submit"
                            variant="secondary"
                        >{{ __('Change number') }}</x-guardian::button>
                    </form>
                @endif
            </section>
        @endif

        @if (count($recoveryCodes) > 0)
            <section class="space-y-3">
                <h2 class="text-sm font-medium text-zinc-900 dark:text-zinc-100">{{ __('Recovery codes') }}</h2>
                <p class="text-sm text-zinc-600 dark:text-zinc-400">
                    {{ __('Store them safely: each one can be used once if you lose access to your authenticator.') }}
                </p>
                <ul class="grid gap-2 rounded-md bg-zinc-100 p-3 font-mono text-sm text-zinc-900 sm:grid-cols-2 dark:bg-zinc-800 dark:text-zinc-100">
                    @foreach ($recoveryCodes as $code)
                        <li>{{ $code }}</li>
                    @endforeach
                </ul>
                <div x-data="{ copied: false }">
                    <x-guardian::button
                        variant="secondary"
                        x-on:click="navigator.clipboard.writeText({{ Js::from(implode(PHP_EOL, $recoveryCodes)) }}); copied = true; setTimeout(() => copied = false, 2000)"
                    >
                        <span x-show="! copied">{{ __('Copy codes') }}</span>
                        <span x-show="copied" x-cloak>{{ __('Copied!') }}</span>
                    </x-guardian::button>
                </div>
            </section>
        @elseif ($canManageRecoveryCodes)
            <p class="text-sm text-zinc-600 dark:text-zinc-400">
                {{ __('Recovery codes are configured for your account (:count available).', ['count' => $recoveryCodesCount]) }}
            </p>
        @endif

        <div class="flex flex-wrap gap-3">
            @if ($awaitingContinueAfterSetup)
                <x-guardian::button wire:click="continueAfterSetup">{{ __('Continue') }}</x-guardian::button>
            @else
                @if (count($recoveryCodes) > 0 || $canManageRecoveryCodes)
                    <x-guardian::button variant="secondary" wire:click="regenerateRecoveryCodes">
                        {{ __('Regenerate recovery codes') }}
                    </x-guardian::button>
                @endif

                @if ($canDisable)
                    <x-guardian::button
                        variant="danger"
                        wire:click="disable"
                        :wire:confirm="__('Disable two-factor authentication?')"
                    >
                        {{ __('Disable two-factor') }}
                    </x-guardian::button>
                @endif
            @endif
        </div>

        @if (count($trustedDevices) > 0)
            <section class="space-y-3">
                <h2 class="text-sm font-medium text-zinc-900 dark:text-zinc-100">{{ __('Trusted devices') }}</h2>

                <x-guardian::devices
                    :items="$trustedDevices"
                    revoke="revokeTrustedDevice"
                    revoke-all="revokeAllTrustedDevices"
                    :revoke-label="__('Revoke')"
                    :revoke-all-label="__('Revoke all trusted devices')"
                    :revoke-confirm="__('Revoke this device?')"
                    :revoke-all-confirm="__('Revoke all trusted devices?')"
                />
            </section>
        @endif
    @else
        @if (! $pending && $asksForPhone)
            <form wire:submit="prepare" class="space-y-4">
                <x-guardian::field :label="__('Mobile number')" name="phone" type="tel" autocomplete="tel" />
                <x-guardian::button type="submit">{{ __('Send code') }}</x-guardian::button>
            </form>
        @elseif (! $pending)
            <x-guardian::button wire:click="prepare">{{ __('Generate setup secret') }}</x-guardian::button>
        @else
            <p class="text-sm text-zinc-600 dark:text-zinc-400">
                {{
                    match ($method?->value) {
                        'email' => __('We sent a 6-digit verification code to your email. Enter it below to enable two-factor authentication.'),
                        'sms' => __('We sent a 6-digit verification code by SMS. Enter it below to enable two-factor authentication.'),
                        default => __('Scan the QR code with your authenticator app, or enter the secret by hand, then type the code it shows.'),
                    }
                }}
            </p>

            @unless ($method?->requiresDelivery())
                <div class="grid items-start gap-6 md:grid-cols-2">
                    {{-- Generated by the server from the secret, so it is safe to print. --}}
                    @if ($qrSvg)
                        <div
                            class="mx-auto max-w-[14rem] rounded-md bg-white p-2"
                            role="img"
                            aria-label="{{ __('QR code for authenticator app setup') }}"
                        >
                            {!! $qrSvg !!}
                        </div>
                    @endif

                    <div class="space-y-3">
                        <div>
                            <p class="text-xs font-medium text-zinc-500 dark:text-zinc-400">{{ __('Secret') }}</p>
                            <pre class="rounded-md bg-zinc-100 p-3 text-sm break-all whitespace-pre-wrap text-zinc-900 dark:bg-zinc-800 dark:text-zinc-100">{{ $secret }}</pre>
                        </div>
                        @if ($uri)
                            <div>
                                <p class="text-xs font-medium text-zinc-500 dark:text-zinc-400">
                                    {{ __('OTPAuth URI') }}
                                </p>
                                <pre class="rounded-md bg-zinc-100 p-3 text-sm break-all whitespace-pre-wrap text-zinc-900 dark:bg-zinc-800 dark:text-zinc-100">{{ $uri }}</pre>
                            </div>
                        @endif
                    </div>
                </div>
            @endunless

            <form wire:submit="enable" class="space-y-4">
                <x-guardian::field
                    :label="__('Verification code')"
                    name="code"
                    autocomplete="one-time-code"
                    inputmode="numeric"
                    autofocus
                />

                <div class="flex flex-wrap gap-3">
                    <x-guardian::button type="submit">{{ __('Enable two-factor') }}</x-guardian::button>

                    {{-- Still offered: a new secret, or the code sent again when it didn't arrive. --}}
                    <x-guardian::button variant="secondary" wire:click="prepare">
                        {{ $method?->requiresDelivery() ? __('Send the code again') : __('Generate setup secret') }}
                    </x-guardian::button>
                </div>
            </form>
        @endif
    @endif
</x-guardian::card>

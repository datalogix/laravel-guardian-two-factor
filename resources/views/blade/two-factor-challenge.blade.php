<x-guardian::card
    page="two-factor-challenge"
    :title="__('Two-factor authentication')"
    :description="match ($method?->value) {
        'email' => __('Enter the code we sent to your email.'),
        'sms' => __('Enter the code we sent by SMS.'),
        default => __('Enter the code from your authenticator app.'),
    }"
>
    <div x-data="{ recovery: false }" class="space-y-6">
        <form wire:submit="submit" class="space-y-4">
            <template x-if="! recovery">
                <x-guardian::field
                    :label="__('Verification code')"
                    name="code"
                    autocomplete="one-time-code"
                    inputmode="numeric"
                    autofocus
                />
            </template>

            <template x-if="recovery">
                <x-guardian::field
                    :label="__('Recovery code')"
                    name="recovery_code"
                    autocomplete="off"
                    x-init="$el.focus()"
                />
            </template>

            @if ($canRememberDevice)
                <x-guardian::checkbox name="remember_device">
                    {{ __('Remember this device for :days days', ['days' => $rememberDeviceDays]) }}
                </x-guardian::checkbox>
            @endif

            <x-guardian::button type="submit" full>{{ __('Continue') }}</x-guardian::button>
        </form>

        <div class="flex flex-col items-center gap-2 text-sm">
            {{-- The code of the other field is cleared, as the page sends the one filled. --}}
            <button
                type="button"
                class="text-zinc-600 underline underline-offset-4 hover:no-underline dark:text-zinc-400"
                x-on:click="
                    recovery = ! recovery;
                    $wire.$set(recovery ? 'code' : 'recovery_code', '', false);
                "
            >
                <span x-show="! recovery">{{ __('Use a recovery code instead') }}</span>
                <span x-show="recovery" x-cloak>{{ __('Use a verification code instead') }}</span>
            </button>

            @if ($method?->requiresDelivery())
                <button
                    type="button"
                    wire:click="resend"
                    wire:loading.attr="disabled"
                    x-show="! recovery"
                    class="text-zinc-600 underline underline-offset-4 hover:no-underline disabled:opacity-60 dark:text-zinc-400"
                >
                    {{ __('Send the code again') }}
                </button>
            @endif
        </div>
    </div>
</x-guardian::card>

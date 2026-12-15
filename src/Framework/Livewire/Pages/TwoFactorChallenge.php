<?php

namespace Datalogix\GuardianTwoFactor\Framework\Livewire\Pages;

use Datalogix\Guardian\Framework\Livewire\Pages\Page;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Support\Routing\Redirector;
use Datalogix\GuardianTwoFactor\Actions\ConfirmTwoFactorChallenge as ConfirmTwoFactorChallengeAction;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorChallengeException;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Arr;
use Illuminate\Support\Facades\Validator;
use Illuminate\Validation\ValidationException;
use Livewire\Attributes\Locked;

class TwoFactorChallenge extends Page
{
    #[Locked]
    public ?TwoFactorMethod $method = null;

    public string $code = '';

    /**
     * Its own field in the view, which switches to it on "use a recovery code".
     */
    public string $recovery_code = '';

    public bool $remember_device = false;

    public function mount(): void
    {
        if (! TwoFactorPlugin::get()->hasPendingTwoFactorChallenge()) {
            Redirector::redirectToLogin();

            return;
        }

        $this->method = TwoFactorPlugin::get()->getPendingTwoFactorChallengeMethod();
    }

    protected function getViewData(): array
    {
        return [
            'canRememberDevice' => TwoFactorPlugin::get()->shouldRememberTwoFactorOnDevice(),
            'rememberDeviceDays' => TwoFactorPlugin::get()->getTwoFactorRememberForDays(),
        ];
    }

    /**
     * @return mixed
     */
    public function submit()
    {
        return $this->forgettingSecrets(function () {
            $action = app(ConfirmTwoFactorChallengeAction::class);
            $field = filled($this->recovery_code) ? 'recovery_code' : 'code';

            try {
                $data = Validator::make(
                    ['code' => $this->{$field}, 'remember_device' => $this->remember_device],
                    $action::rules(),
                )->validate();

                $result = $action($data);
            } catch (ValidationException $exception) {
                throw ValidationException::withMessages([$field => Arr::flatten($exception->errors())]);
            }

            return $result->toResponse(Guardian::getLoginFeature()->getResponse());
        }, 'code', 'recovery_code');
    }

    public function resend(): void
    {
        try {
            TwoFactorPlugin::get()->resendPendingTwoFactorChallengeCode();
        } catch (TwoFactorChallengeException $exception) {
            // Not under the code field: asking for a recovery code instead hides it.
            $this->flashFailure($exception);
        }
    }
}

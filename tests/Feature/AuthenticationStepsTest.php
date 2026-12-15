<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Testing\Fixtures\Steps\AcceptTermsStep;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;

test('the steps of the core and of the plugins come in order', function () {
    expect(array_keys(Fortress::make()->id('app')->plugin(TwoFactorPlugin::make())->getAuthenticationSteps()))->toBe(['two-factor-challenge', 'two-factor-setup']);
});

test('a step is placed before or after another', function () {
    $fortress = Fortress::make()->id('app')->plugin(TwoFactorPlugin::make())
        ->authenticationStep('terms', AcceptTermsStep::class, before: 'two-factor-challenge')
        ->authenticationStep('welcome', AcceptTermsStep::class, after: 'two-factor-setup');

    expect(array_keys($fortress->getAuthenticationSteps()))->toBe(['terms', 'two-factor-challenge', 'two-factor-setup', 'welcome']);
});

test('a step of the same name is replaced where it is', function () {
    $fortress = Fortress::make()->id('app')->plugin(TwoFactorPlugin::make())->authenticationStep('two-factor-challenge', AcceptTermsStep::class);

    expect(array_keys($fortress->getAuthenticationSteps()))->toBe(['two-factor-challenge', 'two-factor-setup']);
    expect($fortress->getAuthenticationStep('two-factor-challenge'))->toBeInstanceOf(AcceptTermsStep::class);
});

test('a step is moved when placed again', function () {
    $fortress = Fortress::make()->id('app')->authenticationStep('terms', AcceptTermsStep::class)
        ->plugin(TwoFactorPlugin::make())
        ->authenticationStep('terms', AcceptTermsStep::class, after: 'two-factor-setup');

    expect(array_keys($fortress->getAuthenticationSteps()))->toBe(['two-factor-challenge', 'two-factor-setup', 'terms']);
});

test('a step is removed', function () {
    $fortress = Fortress::make()->id('app')->plugin(TwoFactorPlugin::make())->withoutAuthenticationStep('two-factor-setup');

    expect($fortress->hasAuthenticationStep('two-factor-setup'))->toBeFalse();
    expect($fortress->hasAuthenticationStep('two-factor-challenge'))->toBeTrue();
});

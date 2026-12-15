<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Framework\Inertia;

test('the pages get their lines in the language of the request', function () {
    app()->setLocale('pt_BR');

    $translations = $this->inertiaGet('/login')->json('props.translations');

    expect($translations['Log in'])->toBe('Entrar');
    expect($translations['Remember this device for :days days'])->toBe('Lembrar deste dispositivo por :days dias');
});

test('only the lines the pages show are sent', function () {
    app()->setLocale('pt_BR');

    $translations = $this->inertiaGet('/login')->json('props.translations');

    expect($translations)->toHaveKey('Log in');
    // A line of the e-mails, which no page shows.
    expect($translations)->not->toHaveKey('Your two-factor authentication code');
});

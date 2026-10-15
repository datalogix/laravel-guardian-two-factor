<?php

namespace Datalogix\GuardianTwoFactor\Notifications\Concerns;

trait QueuesTwoFactorCode
{
    protected function queueTwoFactorCode(): void
    {
        $this->locale(app()->getLocale());
        $this->onConnection(config('guardian.queues.codes.connection'));
        $this->onQueue(config('guardian.queues.codes.queue'));
    }
}

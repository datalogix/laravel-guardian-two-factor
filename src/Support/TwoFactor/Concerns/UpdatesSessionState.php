<?php

namespace Datalogix\GuardianTwoFactor\Support\TwoFactor\Concerns;

use Datalogix\Guardian\Support\Session\SessionState;

/**
 * @property SessionState $state
 */
trait UpdatesSessionState
{
    /**
     * The state `$mutator` returns takes the place of the unexpired one: `null`, and nothing put, when there is none.
     *
     * @param  callable(array<string, mixed>): array<string, mixed>  $mutator
     * @return array<string, mixed>|null
     */
    protected function updateState(string $key, callable $mutator, int|false|null $timeoutSeconds): ?array
    {
        if (! $state = $this->state->getUnexpired($key, $timeoutSeconds)) {
            return null;
        }

        $this->state->put($key, $updated = $mutator($state));

        return $updated;
    }
}

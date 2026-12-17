<?php

namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

class VerifyApiToken
{
    /**
     * Build the middleware string restricting a route to the given services.api_keys entries.
     */
    public static function using(string ...$clients): string
    {
        return static::class.':'.implode(',', $clients);
    }

    /**
     * Handle an incoming request and verify the API token belongs to one of the given clients.
     */
    public function handle(Request $request, Closure $next, string ...$clients): Response
    {
        $token = $request->header('X-API-Token');

        foreach ($clients as $client) {
            $configuredToken = config("services.api_keys.{$client}");

            if ($token && ! empty($configuredToken) && hash_equals($configuredToken, $token)) {
                $request->attributes->set('api_client', $client);

                return $next($request);
            }
        }

        abort(401, 'Unauthorised');
    }
}

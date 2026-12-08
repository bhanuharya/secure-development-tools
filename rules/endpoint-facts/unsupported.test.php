<?php
// Annotated tests for PHP rules in rules/endpoint-facts/unsupported.yaml.
// ruleid: fact.unsupported.php.laravel
use Illuminate\Support\Facades\Route;
// ruleid: fact.unsupported.php.symfony
use Symfony\Component\Routing\Attribute\Route as SymfonyRoute;

// ruleid: fact.unsupported.php.laravel
Route::get('/orders', [OrderController::class, 'index']);

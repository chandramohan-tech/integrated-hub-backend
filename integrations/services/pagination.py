import json
import time
from urllib.parse import urljoin

import requests
from django.core.exceptions import ValidationError as DjangoValidationError

from integrations.models import ApiOperation, validate_pagination_configuration

from .http_client import ApplicationConfigurationError, MAX_RESPONSE_BYTES


class PaginationError(Exception):
    pass


class PaginationEngine:
    def initial_params(self, operation, query_params):
        strategy = operation.pagination_strategy
        config = operation.pagination_config
        try:
            validate_pagination_configuration(strategy, config)
        except DjangoValidationError as error:
            raise PaginationError('The operation pagination configuration is invalid.') from error
        params = dict(query_params)
        if strategy == ApiOperation.PaginationStrategy.NONE or config.get('enabled') is not True:
            return params
        if operation.method.upper() != ApiOperation.Method.GET:
            raise PaginationError('Pagination is supported only for GET operations.')
        page_size = config.get('page_size', 100)
        if strategy == ApiOperation.PaginationStrategy.PAGE:
            params[config['page_parameter']] = config.get('initial_page', 1)
            params[config['page_size_parameter']] = page_size
        elif strategy == ApiOperation.PaginationStrategy.OFFSET:
            params[config['offset_parameter']] = config.get('initial_offset', 0)
            params[config['page_size_parameter']] = page_size
        elif strategy == ApiOperation.PaginationStrategy.CURSOR:
            if 'initial_cursor' in config and config['cursor_parameter'] not in params:
                params[config['cursor_parameter']] = config['initial_cursor']
        return params

    def execute(self, client, operation, *, endpoint, initial_params, first_response, started_at):
        strategy = operation.pagination_strategy
        config = operation.pagination_config
        if strategy == ApiOperation.PaginationStrategy.NONE or config.get('enabled') is not True:
            return first_response
        try:
            validate_pagination_configuration(strategy, config)
        except DjangoValidationError as error:
            raise PaginationError('The operation pagination configuration is invalid.') from error
        if operation.method.upper() != ApiOperation.Method.GET:
            raise PaginationError('Pagination is supported only for GET operations.')

        data_path = config.get('data_path') or operation.response_config.get('items_path', '')
        records = []
        response = first_response
        params = dict(initial_params)
        page_count = 0
        seen_cursors = set()
        total_response_bytes = 0
        if strategy == ApiOperation.PaginationStrategy.CURSOR:
            initial_cursor = initial_params.get(config['cursor_parameter'])
            if initial_cursor is None:
                initial_cursor = config.get('initial_cursor')
            if initial_cursor is not None:
                seen_cursors.add(initial_cursor)
        initial_url = client.validate_endpoint(endpoint, params=initial_params)
        initial_prepared_url = requests.Request(
            'GET',
            initial_url,
            params=initial_params,
        ).prepare().url
        seen_links = {initial_prepared_url}

        while True:
            if (time.monotonic() - started_at) * 1000 > config.get('max_duration_ms', 30000):
                raise PaginationError('Pagination exceeded its execution time limit.')
            page_count += 1
            items = self._extract(response, data_path)
            if not isinstance(items, list):
                raise PaginationError('The paginated response data must be a list.')
            try:
                page_size_bytes = len(
                    json.dumps(items, ensure_ascii=False, allow_nan=False).encode('utf-8')
                )
            except (TypeError, ValueError) as error:
                raise PaginationError('The paginated response data is invalid.') from error
            total_response_bytes += page_size_bytes
            if total_response_bytes > MAX_RESPONSE_BYTES:
                raise PaginationError('Pagination exceeded its aggregate response size limit.')
            records.extend(items)
            if len(records) > config.get('max_records', 5000):
                raise PaginationError('Pagination exceeded its record limit.')
            if page_count >= config.get('max_pages', 50):
                if self._has_next(strategy, config, response, items):
                    raise PaginationError('Pagination exceeded its page limit.')
                break

            next_value = self._next_value(strategy, config, response, items)
            if next_value is None:
                break
            if (time.monotonic() - started_at) * 1000 > config.get('max_duration_ms', 30000):
                raise PaginationError('Pagination exceeded its execution time limit.')

            if strategy == ApiOperation.PaginationStrategy.PAGE:
                params[config['page_parameter']] += 1
                response = client.request('GET', endpoint, params=params)
            elif strategy == ApiOperation.PaginationStrategy.OFFSET:
                params[config['offset_parameter']] += config.get('page_size', 100)
                response = client.request('GET', endpoint, params=params)
            elif strategy == ApiOperation.PaginationStrategy.CURSOR:
                cursor = next_value
                if cursor in seen_cursors:
                    raise PaginationError('Pagination returned a repeated cursor.')
                seen_cursors.add(cursor)
                params[config['cursor_parameter']] = cursor
                response = client.request('GET', endpoint, params=params)
            else:
                next_url = urljoin(initial_url, next_value)
                if next_url in seen_links:
                    raise PaginationError('Pagination returned a repeated next URL.')
                seen_links.add(next_url)
                try:
                    response = client.request_same_origin_url('GET', next_url)
                except ApplicationConfigurationError as error:
                    raise PaginationError('The next-page URL was rejected by the transport security policy.') from error
        return records

    def _has_next(self, strategy, config, response, items):
        return self._next_value(strategy, config, response, items) is not None

    def _next_value(self, strategy, config, response, items):
        if strategy in (ApiOperation.PaginationStrategy.PAGE, ApiOperation.PaginationStrategy.OFFSET):
            return True if len(items) >= config.get('page_size', 100) else None
        if strategy == ApiOperation.PaginationStrategy.CURSOR:
            value = self._extract(response, config['next_cursor_path'])
            if value is None or value == '':
                return None
            if isinstance(value, bool) or not isinstance(value, (str, int, float)):
                raise PaginationError('The next-page cursor is invalid.')
            return value
        if strategy == ApiOperation.PaginationStrategy.LINK:
            value = self._extract(response, config['next_url_path'])
            if value is None or value == '':
                return None
            if not isinstance(value, str) or len(value) > 8192:
                raise PaginationError('The next-page URL is invalid.')
            return value
        return None

    @staticmethod
    def _extract(value, path):
        if not path:
            return value
        current = value
        for part in path.split('.'):
            if isinstance(current, dict):
                if part not in current:
                    return None
                current = current[part]
            elif isinstance(current, list) and part.isdecimal():
                index = int(part)
                if index >= len(current):
                    return None
                current = current[index]
            else:
                return None
        return current

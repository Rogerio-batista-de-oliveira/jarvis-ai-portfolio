import 'dart:convert';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:jarvis_ai/core/ai/ai_service.dart';
class RecordingClient extends http.BaseClient {
  final requests = <http.BaseRequest>[];
  int statusCode = 200;
  String body = '{}';
  bool fail = false;
  @override
  Future<http.StreamedResponse> send(
    http.BaseRequest request,
  ) async {
    requests.add(request);
    if (fail) {
      throw StateError('synthetic transport error');
    }
    return http.StreamedResponse(
      Stream<List<int>>.value(utf8.encode(body)),
      statusCode,
      request: request,
      headers: {
        'content-type': 'application/json',
        if (statusCode == 302)
          'location': 'http://example.invalid/',
      },
    );
  }
}
void main() {
  final token = List<String>.filled(64, 'a').join();
  AiService configured(RecordingClient client) {
    addTearDown(client.close);
    return AiService(
      client: client,
      environment: {
        'JARVIS_LOCAL_API_TOKEN': token,
      },
    );
  }
  test('All five routes use local bearer authentication', () async {
    final client = RecordingClient();
    final service = configured(client);
    client.body = '{"response":"ok","status":"completed"}';
    expect((await service.sendMessage('test')).response, 'ok');
    client.body = '{"pending_actions":[]}';
    expect(await service.getPendingActions(), isEmpty);
    client.body = '{"description":"synthetic"}';
    expect((await service.confirmAction('test-id')).success, isTrue);
    client.body = '{}';
    expect((await service.cancelAction('test-id')).success, isTrue);
    expect(await service.checkConnection(), isTrue);
    expect(client.requests, hasLength(5));
    expect(
      client.requests.map((request) => request.url.path),
      [
        '/chat',
        '/permissions/pending',
        '/permissions/test-id/confirm',
        '/permissions/test-id/cancel',
        '/health',
      ],
    );
    expect(
      client.requests.map((request) => request.method),
      ['POST', 'GET', 'POST', 'POST', 'GET'],
    );
    for (final request in client.requests) {
      final headers = request.headers.entries.where(
        (entry) => entry.key.toLowerCase() == 'authorization',
      );
      expect(headers, hasLength(1));
      expect(headers.single.value, 'Bearer $token');
      expect(request.url.host, '127.0.0.1');
      expect(request.url.port, 8000);
      expect(request.url.toString(), isNot(contains(token)));
      expect(request.followRedirects, isFalse);
    }
    final chat = client.requests.first as http.Request;
    expect(jsonDecode(chat.body), {'message': 'test'});
    expect(chat.body, isNot(contains(token)));
  });
  test('Missing or malformed credential blocks all network calls',
      () async {
    for (final value in <String?>[
      null,
      '',
      'short',
      List<String>.filled(64, 'A').join(),
      '${token.substring(1)}\n',
      '${token.substring(1)} ',
    ]) {
      final client = RecordingClient();
      addTearDown(client.close);
      final service = AiService(
        client: client,
        environment: {
          'JARVIS_LOCAL_API_TOKEN': ?value,
        },
      );
      expect(service.isAuthenticationConfigured, isFalse);
      expect((await service.sendMessage('test')).status, 'error');
      expect(await service.getPendingActions(), isEmpty);
      expect((await service.confirmAction('test-id')).success, isFalse);
      expect((await service.cancelAction('test-id')).success, isFalse);
      expect(await service.checkConnection(), isFalse);
      expect(client.requests, isEmpty);
    }
  });
  test('Unauthorized responses fail without exposing token', () async {
    final client = RecordingClient();
    final service = configured(client);
    client.statusCode = 401;
    client.body = jsonEncode({'detail': token});
    final chat = await service.sendMessage('test');
    final confirmation = await service.confirmAction('test-id');
    final cancellation = await service.cancelAction('test-id');
    expect(chat.status, 'error');
    expect(chat.response, isNot(contains(token)));
    expect(confirmation.success, isFalse);
    expect(confirmation.message, isNot(contains(token)));
    expect(cancellation.success, isFalse);
    expect(cancellation.message, isNot(contains(token)));
    expect(client.requests, hasLength(3));
  });
  test('Authenticated requests disable redirects', () async {
    final client = RecordingClient();
    final service = configured(client);
    client.statusCode = 302;
    final result = await service.sendMessage('test');
    expect(result.status, 'error');
    expect(client.requests, hasLength(1));
    expect(client.requests.single.followRedirects, isFalse);
  });
  test('Transport errors do not trigger automatic retries', () async {
    final client = RecordingClient();
    final service = configured(client);
    client.fail = true;
    final result = await service.sendMessage('test');
    expect(result.status, 'error');
    expect(client.requests, hasLength(1));
  });
}

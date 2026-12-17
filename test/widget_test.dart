import 'package:flutter_test/flutter_test.dart';
import 'package:jarvis_ai/main.dart';

void main() {
  testWidgets(
    'JARVIS inicia corretamente',
    (WidgetTester tester) async {
      await tester.pumpWidget(const JarvisApp());

      expect(find.text('JARVIS'), findsOneWidget);
      expect(
        find.text('ASSISTENTE INTELIGENTE'),
        findsOneWidget,
      );
      expect(
        find.text('Olá. Estou pronto para ajudar.'),
        findsOneWidget,
      );
    },
  );
}
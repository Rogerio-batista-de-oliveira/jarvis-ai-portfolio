import json

import os

from threading import Lock
from functools import wraps


from fastapi import FastAPI, HTTPException

from openai import OpenAI

from pydantic import BaseModel


from memory.conversation_store import ConversationStore

from memory.memory_store import MemoryStore

from permissions.permission_manager import PermissionManager

from tools.memory_tools import MemoryTools

from tools.tool_definitions import MEMORY_TOOL_DEFINITIONS

from system_tools.file_system import (
    create_directory,
    create_file,
    delete_path,
    edit_file,
    list_directory,
    list_quarantine,
    quarantine_info,
    preview_restore_original,
    move_path,
    path_exists,
    restore_path,
    restore_original_path,
)
from system_tools.system_info import get_system_info
from system_tools.tool_definitions import SYSTEM_TOOL_DEFINITIONS

# Local API authentication
from security.local_api_auth import LocalAPIAuthenticator
from security.authentication_middleware import (
    LocalAPIAuthenticationMiddleware,
)

from security.tool_policy import (
    DIRECT,
    CONFIRMATION_REQUIRED,
    classify_tool,
)
from security.tool_validation import (
    ToolArgumentValidator,
    ToolValidationError,
)

from permissions.permission_manager import PendingActionConflictError
from security.tool_policy import is_generic_permission_tool


# Validate local API credentials before initializing services.
# Missing or invalid configuration must prevent startup.
local_api_authenticator = LocalAPIAuthenticator.from_environment()
MODEL_NAME = "gpt-6-luna"

ALL_TOOL_DEFINITIONS = [
    *MEMORY_TOOL_DEFINITIONS,
    *SYSTEM_TOOL_DEFINITIONS,
]

# Fail closed if the registered tools or schemas
# do not match the approved security policy.
tool_argument_validator = ToolArgumentValidator(
    ALL_TOOL_DEFINITIONS
)


if not os.getenv("OPENAI_API_KEY"):

    raise RuntimeError("OPENAI_API_KEY não encontrada.")


client = OpenAI()


memory_store = MemoryStore()

conversation_store = ConversationStore()

memory_tools = MemoryTools(memory_store)

permission_manager = PermissionManager()


app = FastAPI(
    title="JARVIS Core",
    version="0.9.1",
)

# Protect every HTTP route, including documentation endpoints.
app.add_middleware(
    LocalAPIAuthenticationMiddleware,
    authenticator=local_api_authenticator,
)


# V0.6.4:

# O conversation_id é recuperado do SQLite quando

# o backend inicia.

conversation_id: str | None = conversation_store.get_conversation_id()
# Conversation concurrency protection.
# This lock protects a single server process.
conversation_lock = Lock()
def require_conversation_lock(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        acquired = conversation_lock.acquire(
            blocking=False
        )
        if not acquired:
            raise HTTPException(
                status_code=409,
                detail={
                    "code": "conversation_busy",
                    "message": (
                        "A conversa esta ocupada. "
                        "Aguarde a operacao atual terminar."
                    ),
                },
            )
        try:
            return function(*args, **kwargs)
        finally:
            conversation_lock.release()
    return wrapper



class ChatRequest(BaseModel):

    message: str


class ChatResponse(BaseModel):

    response: str

    status: str = "completed"

    pending_action_id: str | None = None


class MemoryRequest(BaseModel):

    content: str

    category: str = "general"


def build_memory_context() -> str:

    memories = memory_store.get_memories(limit=20)

    if not memories:

        return "Nenhuma memória persistente disponível."

    lines = []

    for memory in memories:

        lines.append(
            f"- ID {memory['id']} " f"[{memory['category']}] " f"{memory['content']}"
        )

    return "\n".join(lines)


def build_instructions() -> str:

    memory_context = build_memory_context()

    return f"""

Você é JARVIS, um assistente pessoal inteligente.



Responda em português por padrão.

Seja claro, objetivo e útil.



Use o contexto da conversa atual para compreender

referências a mensagens anteriores.



Você possui ferramentas de memória persistente.



REGRAS DE MEMÃ“RIA:



1. Use memory_save SOMENTE quando o usuário pedir

explicitamente para lembrar, memorizar, guardar ou

salvar uma informação para conversas futuras.



2. Não salve automaticamente todas as mensagens.



3. Use memory_search quando precisar recuperar

informações persistentes relevantes.



4. Use memory_update somente quando o usuário pedir

explicitamente para corrigir ou alterar uma memória

existente.



5. Use memory_delete somente quando o usuário pedir

explicitamente para esquecer ou excluir uma memória.



6. Identifique corretamente a memória antes de

atualizá-la ou solicitar sua exclusão.



7. memory_delete é uma ação protegida.

A exclusão real somente poderá ocorrer depois da

confirmação explícita do usuário.



8. Se uma ferramenta informar status

pending_confirmation, a aÃ§Ã£o NÃƒO foi executada.



9. Nunca diga que uma memória foi excluída enquanto

a autorização ainda estiver pendente.



10. Nunca invente memórias.



11. Não execute ações no computador.

REGRAS DE FERRAMENTAS LOCAIS:

11. Você possui ferramentas locais de sistema com acesso limitado.

12. system_info, path_exists e list_directory são ferramentas SOMENTE LEITURA.

13. Use system_info quando precisar consultar informações básicas
sobre o sistema onde o JARVIS está sendo executado.

14. Use path_exists para verificar arquivos ou diretórios somente
dentro das raízes autorizadas.

15. Use list_directory para listar diretórios somente dentro das
raízes autorizadas.

16. create_file pode solicitar a criação de um NOVO arquivo dentro
das raízes autorizadas. create_file é uma ação protegida e exige
confirmação explícita do usuário antes da gravação real.

17. Se create_file retornar status pending_confirmation, o arquivo
NÃO foi criado. Nunca diga que o arquivo foi criado enquanto a
autorização estiver pendente.

18. create_file nunca deve ser usada para sobrescrever arquivos
existentes. O diretório-pai precisa existir e o backend limita o
conteúdo a 65536 bytes.

19. edit_file pode solicitar a substituição completa do conteúdo de um
arquivo EXISTENTE dentro das raízes autorizadas. edit_file é uma ação
protegida e exige confirmação explícita do usuário antes da alteração real.

20. Se edit_file retornar status pending_confirmation, o arquivo NÃO foi
alterado. Nunca diga que a edição foi aplicada enquanto a autorização
estiver pendente.

21. edit_file cria um backup antes da alteração. Nunca tente sobrescrever
um backup existente. O backend limita o novo conteúdo e o arquivo existente
a 65536 bytes.

22. create_directory pode solicitar a criação de um NOVO diretório
dentro das raízes autorizadas. create_directory é uma ação protegida e
exige confirmação explícita do usuário antes da criação real.

23. Se create_directory retornar status pending_confirmation, o diretório
NÃO foi criado. Nunca diga que o diretório foi criado enquanto a autorização
estiver pendente.

24. create_directory nunca deve reutilizar ou sobrescrever um caminho
existente. O diretório-pai precisa existir e diretórios-pai ausentes não
devem ser criados automaticamente.

25. move_path pode solicitar mover ou renomear um arquivo ou diretório
existente dentro das raízes autorizadas. move_path é uma ação protegida
e exige confirmação explícita do usuário antes da alteração real.

26. Se move_path retornar status pending_confirmation, nenhum arquivo ou
diretório foi movido ou renomeado. Nunca diga que a movimentação foi
concluída enquanto a autorização estiver pendente.

27. move_path nunca deve sobrescrever um destino existente. A origem e o
destino precisam estar dentro das raízes autorizadas, e o diretório-pai
do destino precisa existir. Nunca tente mover um diretório para dentro
dele próprio.

28. delete_path pode solicitar a remoção segura de um arquivo ou diretório
existente dentro das raízes autorizadas. delete_path é uma ação protegida
e exige confirmação explícita do usuário antes da alteração real.

29. Se delete_path retornar status pending_confirmation, o arquivo ou
diretório NÃO foi removido da localização original. Nunca diga que a
remoção foi concluída enquanto a autorização estiver pendente.

30. delete_path NÃO apaga permanentemente o item. Depois da confirmação,
o backend move o item para a quarentena interna do JARVIS. Nunca descreva
essa operação como exclusão permanente. Caminhos fora da allowlist,
symlinks, a raiz autorizada e itens já na quarentena devem ser recusados.

31. restore_path pode solicitar a restauração segura de um arquivo ou
diretório existente na quarentena interna do JARVIS para um destino
autorizado. restore_path é uma ação protegida e exige confirmação
explícita do usuário antes da alteração real.

32. Se restore_path retornar status pending_confirmation, nenhum item foi
restaurado. Nunca diga que a restauração foi concluída enquanto a
autorização estiver pendente.

33. restore_path somente pode restaurar itens diretos da quarentena interna.
O destino precisa estar dentro das raízes autorizadas, nunca pode ser
sobrescrito e seu diretório-pai precisa existir.

34. Nunca tente contornar a política de caminhos autorizados.

35. Se uma ferramenta retornar path_not_allowed, source_path_not_allowed
ou destination_path_not_allowed, informe ao usuário que o caminho está
fora da área autorizada. Não tente acessar, mover, remover ou gravar no
mesmo local por outro caminho.

36. Nunca diga que possui acesso irrestrito ao computador.
Seu acesso local é limitado às ferramentas disponibilizadas pelo
backend e às raízes explicitamente autorizadas.



MEMÃ“RIAS PERSISTENTES ATUAIS:



{memory_context}

"""


def execute_tool(
    tool_name: str,
    arguments: dict,
) -> dict:


    # Validate every execution, including confirmed
    # actions retrieved from persistent storage.
    try:
        arguments = tool_argument_validator.validate(
            tool_name,
            arguments,
        )
    except ToolValidationError:
        return {
            "success": False,
            "error": "tool_validation_failed",
        }
    try:

        if tool_name == "memory_save":

            return memory_tools.save(
                content=arguments["content"],
                category=arguments.get(
                    "category",
                    "general",
                ),
            )

        if tool_name == "memory_search":

            return memory_tools.search(
                query=arguments["query"],
                limit=arguments.get("limit", 10),
            )

        if tool_name == "memory_update":

            return memory_tools.update(
                memory_id=arguments["memory_id"],
                content=arguments["content"],
                category=arguments.get("category"),
            )
        if tool_name == "memory_delete":
            return memory_tools.delete(
                memory_id=arguments["memory_id"],
            )

        if tool_name == "system_info":
            return get_system_info()

        if tool_name == "path_exists":
            return path_exists(
                path=arguments["path"],
            )

        if tool_name == "list_directory":
            return list_directory(
                path=arguments["path"],
                limit=arguments.get("limit", 100),
            )

        if tool_name == "list_quarantine":
            return list_quarantine(
                limit=arguments.get("limit", 100),
            )
        if tool_name == "quarantine_info":
            return quarantine_info(
                quarantine_path=arguments["quarantine_path"],
            )
        if tool_name == "preview_restore_original":
            return preview_restore_original(
                quarantine_path=arguments["quarantine_path"],
            )
        if tool_name == "create_file":
            return create_file(
                path=arguments["path"],
                content=arguments.get("content", ""),
            )

        if tool_name == "edit_file":
            return edit_file(
                path=arguments["path"],
                content=arguments["content"],
            )

        if tool_name == "create_directory":
            return create_directory(
                path=arguments["path"],
            )

        if tool_name == "move_path":
            return move_path(
                source_path=arguments["source_path"],
                destination_path=arguments["destination_path"],
            )

        if tool_name == "delete_path":
            return delete_path(
                path=arguments["path"],
            )

        if tool_name == "restore_path":
            return restore_path(
                quarantine_path=arguments["quarantine_path"],
                destination_path=arguments["destination_path"],
            )

        if tool_name == "restore_original_path":
            return restore_original_path(
                quarantine_path=arguments["quarantine_path"],
            )

        return {
            "success": False,
            "error": (f"Ferramenta desconhecida: {tool_name}"),
        }

    except (KeyError, TypeError, ValueError) as error:

        return {
            "success": False,
            "tool_name": tool_name,
            "error": str(error),
        }


def describe_protected_action(
    tool_name: str,
    arguments: dict,
) -> str:

    if tool_name == "create_file":
        path = arguments.get("path", "")
        content = arguments.get("content", "")
        content_bytes = len(content.encode("utf-8")) if isinstance(content, str) else 0

        return (
            "Criar novo arquivo no sistema de arquivos autorizado: "
            f"{path} "
            f"({content_bytes} bytes UTF-8). "
            "O arquivo não será sobrescrito se já existir."
        )

    if tool_name == "edit_file":
        path = arguments.get("path", "")
        content = arguments.get("content", "")
        content_bytes = len(content.encode("utf-8")) if isinstance(content, str) else 0

        return (
            "Editar arquivo existente no sistema de arquivos autorizado: "
            f"{path} "
            f"({content_bytes} bytes UTF-8 de novo conteúdo). "
            "A edição substituirá completamente o conteúdo do arquivo. "
            "Um backup será criado antes da alteração e não será sobrescrito "
            "se já existir."
        )

    if tool_name == "create_directory":
        path = arguments.get("path", "")

        return (
            "Criar novo diretório no sistema de arquivos autorizado: "
            f"{path}. "
            "O caminho não será reutilizado ou sobrescrito se já existir. "
            "O diretório-pai precisa existir."
        )

    if tool_name == "move_path":
        source_path = arguments.get("source_path", "")
        destination_path = arguments.get("destination_path", "")

        return (
            "Mover ou renomear caminho no sistema de arquivos autorizado: "
            f"{source_path} -> {destination_path}. "
            "O destino não será sobrescrito se já existir. "
            "O diretório-pai do destino precisa existir."
        )

    if tool_name == "delete_path":
        path = arguments.get("path", "")

        return (
            "Remover com segurança caminho do sistema de arquivos autorizado: "
            f"{path}. "
            "O item NÃO será apagado permanentemente. "
            "Após a confirmação, ele será movido para a quarentena interna "
            "do JARVIS."
        )

    if tool_name == "restore_path":
        quarantine_path = arguments.get("quarantine_path", "")
        destination_path = arguments.get("destination_path", "")

        return (
            "Restaurar item da quarentena interna do JARVIS: "
            f"{quarantine_path} -> {destination_path}. "
            "O destino precisa estar autorizado, não será sobrescrito se já existir "
            "e seu diretório-pai precisa existir."
        )

    if tool_name == "restore_original_path":
        quarantine_path = arguments.get("quarantine_path", "")

        return (
            "Restaurar item da quarentena interna do JARVIS para o caminho original "
            "registrado nos metadados internos. O caminho original não será inferido "
            "pelo nome do item. O destino precisa estar autorizado e nunca será "
            "sobrescrito. A restauração só ocorrerá após esta confirmação. "
            f"Item na quarentena: {quarantine_path}."
        )

    if tool_name == "memory_delete":

        memory_id = arguments.get("memory_id")

        memories = memory_store.get_memories(limit=100)

        for memory in memories:

            if memory["id"] == memory_id:

                return (
                    "Excluir permanentemente a memória "
                    f"ID {memory_id}: "
                    f"{memory['content']}"
                )

        return "Excluir permanentemente a memória " f"ID {memory_id}."

    return f"Executar ação protegida: {tool_name}"


def create_tool_output(
    call_id: str,
    result: dict,
) -> dict:

    return {
        "type": "function_call_output",
        "call_id": call_id,
        "output": json.dumps(
            result,
            ensure_ascii=False,
        ),
    }



def _is_chat_visible_action(action) -> bool:
    """Expose only ordinary confirmation tools."""
    if action is None:
        return False
    try:
        return is_generic_permission_tool(
            action.tool_name
        ) is True
    except Exception:
        return False
def _private_authorization_response() -> ChatResponse:
    """Return no private action data."""
    return ChatResponse(
        response=(
            "Existe uma operacao protegida que "
            "precisa ser resolvida antes de continuar. "
            "Utilize a interface autorizada correspondente."
        ),
        status="protected_operation_blocked",
        pending_action_id=None,
    )
def _get_chat_authorization_blocker():
    """Preserve global authorization blocking."""
    checks = (
        (
            "interrupted",
            permission_manager.get_first_interrupted_action,
        ),
        (
            "executing",
            permission_manager.get_first_executing_action,
        ),
        (
            "pending",
            permission_manager.get_first_pending_action,
        ),
    )
    for state, lookup in checks:
        action = lookup()
        if action is not None:
            return state, action
    return None, None
def pending_action_response(
    action,
) -> ChatResponse:

    if not _is_chat_visible_action(action):
        return _private_authorization_response()
    return ChatResponse(
        response=(
            "Existe uma ação aguardando sua " "confirmação:\n\n" f"{action.description}"
        ),
        status="pending_confirmation",
        pending_action_id=action.action_id,
    )


def sync_authorization_result(
    action,
    decision: str,
    result: dict | None = None,
) -> bool:

    if not _is_chat_visible_action(action):
        return False
    if conversation_id is None:

        print("Sincronização ignorada: " "nenhuma Conversation ativa.")

        return False

    if decision == "confirmed":

        content = (
            "ATUALIZAÃ‡ÃƒO INTERNA DE AUTORIZAÃ‡ÃƒO:\n"
            f"A ação protegida {action.tool_name} "
            f"(action_id={action.action_id}) foi "
            "CONFIRMADA pelo usuário e executada.\n"
            f"Descrição: {action.description}\n"
            "Resultado real da execução: "
            f"{json.dumps(result or {}, ensure_ascii=False)}\n"
            "Considere esta autorização concluída. "
            "Ela não está mais pendente."
        )

    elif decision == "cancelled":

        content = (
            "ATUALIZAÃ‡ÃƒO INTERNA DE AUTORIZAÃ‡ÃƒO:\n"
            f"A ação protegida {action.tool_name} "
            f"(action_id={action.action_id}) foi "
            "CANCELADA pelo usuário.\n"
            f"Descrição: {action.description}\n"
            "A aÃ§Ã£o NÃƒO foi executada. "
            "Considere esta autorização concluída e "
            "não mais pendente."
        )

    else:

        raise ValueError("Decisão de autorização inválida: " f"{decision}")

    try:

        client.conversations.items.create(
            conversation_id=conversation_id,
            items=[
                {
                    "type": "message",
                    "role": "developer",
                    "content": content,
                }
            ],
        )

        print("Conversation sincronizada com decisão " f"de autorização: {decision}")

        return True

    except Exception as error:

        # O SQLite continua sendo a autoridade.

        # Uma falha na sincronização não desfaz uma

        # ação local já concluída ou cancelada.

        print("Aviso: falha ao sincronizar autorizacao.")

        return False


def create_and_persist_conversation() -> str:

    global conversation_id

    conversation = client.conversations.create()

    conversation_id = conversation.id

    conversation_store.save_conversation_id(conversation_id)

    print("Nova conversa JARVIS criada e persistida: " f"{conversation_id}")

    return conversation_id


@app.get("/health")
def health():

    return {
        "status": "online",
        "system": "JARVIS Core",
        "version": app.version,
        "conversation_memory": True,
        "persistent_conversation": True,
        "conversation_id_loaded": conversation_id is not None,
        "authorization_sync": True,
        "persistent_memory": True,
        "persistent_permissions": True,
        "permission_manager": True,
        "single_pending_action_policy": True,
        "backend_pending_action_lock": True,
        "single_execution_claim": True,
        "interrupted_action_recovery": True,
        "filesystem_write_confirmation": True,
        "create_file_no_overwrite": True,
        "create_file_max_bytes": 65536,
        "edit_file_backup": True,
        "edit_file_backup_no_overwrite": True,
        "edit_file_max_bytes": 65536,
        "create_directory_no_overwrite": True,
        "create_directory_requires_existing_parent": True,
        "move_path_no_overwrite": True,
        "move_path_requires_existing_parent": True,
        "move_path_requires_confirmation": True,
        "delete_path_quarantine": True,
        "delete_path_permanent_delete": False,
        "delete_path_requires_confirmation": True,
        "restore_path_from_quarantine": True,
        "restore_path_no_overwrite": True,
        "restore_path_requires_confirmation": True,
        "restore_original_path_from_quarantine": True,
        "restore_original_path_no_overwrite": True,
        "restore_original_path_requires_confirmation": True,
        "tools": [
            "memory_save",
            "memory_search",
            "memory_update",
            "memory_delete",
            "system_info",
            "path_exists",
            "list_directory",
            "create_file",
            "edit_file",
            "create_directory",
            "move_path",
            "delete_path",
            "list_quarantine",
            "quarantine_info",
            "preview_restore_original",
            "restore_path",
            "restore_original_path",
        ],
    }


@app.get("/memories")
def get_memories():

    return {
        "memories": memory_store.get_memories(),
    }


@app.post("/memories")
def add_memory(request: MemoryRequest):

    try:

        memory_id = memory_store.add_memory(
            content=request.content,
            category=request.category,
        )

        return {
            "status": "saved",
            "memory_id": memory_id,
        }

    except ValueError as error:

        raise HTTPException(
            status_code=400,
            detail=str(error),
        )


@app.get("/permissions/pending")
def get_pending_actions():

    return {
        "pending_actions": permission_manager.list_pending_actions(exclude_recovery=True),
    }


@app.get("/permissions/interrupted")
def get_interrupted_actions():
    return {
        "interrupted_actions": (
            permission_manager.list_interrupted_actions(exclude_recovery=True)
        ),
    }
@app.post("/permissions/{action_id}/confirm")
@require_conversation_lock
def confirm_action(action_id: str):
    action = permission_manager.claim_action(action_id, exclude_recovery=True)

    if action is None:
        action_status = permission_manager.get_action_status(action_id, exclude_recovery=True)

        if action_status is None:
            raise HTTPException(
                status_code=404,
                detail="Acao pendente nao encontrada.",
            )

        if action_status == "interrupted":
            raise HTTPException(
                status_code=409,
                detail=(
                    "A ação foi interrompida por uma reinicialização "
                    "do JARVIS. Por segurança, ela não pode ser "
                    "confirmada ou executada novamente automaticamente."
                ),
            )

        raise HTTPException(
            status_code=409,
            detail=(
                "A ação não está disponível para confirmação. "
                "Ela pode já estar em execução, concluída ou cancelada."
            ),
        )

    try:
        result = execute_tool(
            action.tool_name,
            action.arguments,
        )
        if not isinstance(result, dict):
            raise TypeError("Invalid tool result")
    except Exception as error:
        interrupted = permission_manager.mark_action_interrupted(
            action_id
        )
        print(
            f"Protected action failed: {action_id}. "
            f"Interrupted: {interrupted}. "
            f"Error type: {type(error).__name__}"
        )
        raise HTTPException(
            status_code=500,
            detail={
                "message": (
                    "Falha durante a execucao. "
                    "O resultado da operacao e desconhecido. "
                    "Nao repita a operacao sem verificacao."
                ),
                "action_id": action_id,
                "status": (
                    "interrupted" if interrupted
                    else "unknown"
                ),
            },
        ) from error
    if result.get("success") is not True:
        interrupted = permission_manager.mark_action_interrupted(
            action_id
        )
        print(
            f"Protected action unsuccessful: {action_id}. "
            f"Interrupted: {interrupted}"
        )
        raise HTTPException(
            status_code=409 if interrupted else 500,
            detail={
                "message": (
                    "A operacao falhou. "
                    "Por seguranca, a autorizacao nao pode "
                    "ser reutilizada sem verificacao."
                ),
                "action_id": action_id,
                "status": (
                    "interrupted" if interrupted
                    else "unknown"
                ),
                "result": result,
            },
        )
    completed = permission_manager.complete_action(action_id)

    if not completed:
        raise HTTPException(
            status_code=500,
            detail=(
                "A ação foi executada, mas houve uma "
                "falha ao finalizar a autorização."
            ),
        )

    synced = sync_authorization_result(
        action=action,
        decision="confirmed",
        result=result,
    )

    print("Ação protegida confirmada e executada: " f"{action_id}")

    return {
        "status": "confirmed",
        "action_id": action_id,
        "tool_name": action.tool_name,
        "description": action.description,
        "result": result,
        "conversation_synced": synced,
    }


@app.post("/permissions/{action_id}/cancel")
@require_conversation_lock
def cancel_action(action_id: str):

    action = permission_manager.get_pending_action(action_id, exclude_recovery=True)

    if action is None:

        raise HTTPException(
            status_code=404,
            detail="Ação pendente não encontrada.",
        )

    cancelled = permission_manager.cancel_action(action_id, exclude_recovery=True)

    if not cancelled:

        raise HTTPException(
            status_code=500,
            detail="Não foi possível cancelar a ação.",
        )

    synced = sync_authorization_result(
        action=action,
        decision="cancelled",
    )

    print("Ação protegida cancelada: " f"{action_id}")

    return {
        "status": "cancelled",
        "action_id": action_id,
        "tool_name": action.tool_name,
        "description": action.description,
        "conversation_synced": synced,
    }


@app.post("/permissions/{action_id}/discard-interrupted")
@require_conversation_lock
def discard_interrupted_action(action_id: str):
    discarded = permission_manager.discard_interrupted_action(
        action_id,
        exclude_recovery=True,
    )
    if not discarded:
        raise HTTPException(
            status_code=404,
            detail="Acao interrompida nao encontrada.",
        )
    print(
        "Acao interrompida descartada sem reexecucao: "
        f"{action_id}"
    )
    return {
        "status": "discarded_interrupted",
        "action_id": action_id,
        "reexecuted": False,
        "prior_execution_outcome": "unknown",
    }


@app.post(
    "/chat",
    response_model=ChatResponse,
)
@require_conversation_lock
def chat(request: ChatRequest):

    global conversation_id

    message = request.message.strip()

    if not message:

        raise HTTPException(
            status_code=400,
            detail="A mensagem não pode estar vazia.",
        )

    # O backend é a autoridade sobre autorizações.
    # Uma ação interrompida após reinicialização tem
    # resultado desconhecido e nunca é repetida automaticamente.
    try:
        interrupted_action = permission_manager.get_first_interrupted_action()
    except Exception:
        return _private_authorization_response()

    if interrupted_action is not None:
        if not _is_chat_visible_action(interrupted_action):
            return _private_authorization_response()
        print(
            "Novo comando bloqueado por ação interrompida: "
            f"{interrupted_action.action_id}"
        )

        return ChatResponse(
            response=(
                "Existe uma ação protegida interrompida após "
                "uma reinicialização do JARVIS. Por segurança, "
                "ela não será executada novamente automaticamente. "
                "Resolva essa autorização antes de continuar.\n\n"
                f"{interrupted_action.description}"
            ),
            status="interrupted_authorization",
            pending_action_id=interrupted_action.action_id,
        )

    # Enquanto uma ação protegida estiver em execução,
    # bloqueia novas mensagens para evitar concorrência
    # com a Conversation e com outras autorizações.
    try:
        executing_action = permission_manager.get_first_executing_action()
    except Exception:
        return _private_authorization_response()

    if executing_action is not None:
        if not _is_chat_visible_action(executing_action):
            return _private_authorization_response()
        print(
            "Novo comando bloqueado por ação em execução: "
            f"{executing_action.action_id}"
        )

        return ChatResponse(
            response=(
                "Existe uma ação protegida em execução. "
                "Aguarde a conclusão antes de enviar um novo comando.\n\n"
                f"{executing_action.description}"
            ),
            status="authorization_executing",
            pending_action_id=executing_action.action_id,
        )

    # Enquanto existir uma ação pendente, nenhuma
    # mensagem nova é enviada para a IA.
    try:
        existing_pending_action = permission_manager.get_first_pending_action()
    except Exception:
        return _private_authorization_response()

    if existing_pending_action is not None:

        if not _is_chat_visible_action(existing_pending_action):
            return _private_authorization_response()
        print(
            "Novo comando bloqueado por ação pendente: "
            f"{existing_pending_action.action_id}"
        )

        return pending_action_response(existing_pending_action)

    try:

        # Se não houver Conversation persistida,

        # cria uma nova e salva seu ID no SQLite.

        if conversation_id is None:

            create_and_persist_conversation()

        instructions = build_instructions()

        response = client.responses.create(
            model=MODEL_NAME,
            conversation=conversation_id,
            instructions=instructions,
            input=[
                {
                    "role": "user",
                    "content": message,
                }
            ],
            tools=ALL_TOOL_DEFINITIONS,
        )

        for _ in range(5):

            function_calls = [
                item for item in response.output if item.type == "function_call"
            ]

            if not function_calls:

                try:
                    _, active_action = _get_chat_authorization_blocker()
                except Exception:
                    return _private_authorization_response()
                if active_action is not None:
                    return _private_authorization_response()
                output_text = response.output_text.strip()

                if not output_text:

                    output_text = (
                        "A solicitação foi processada, "
                        "mas não houve resposta em texto."
                    )

                return ChatResponse(
                    response=output_text,
                    status="completed",
                )

            tool_outputs = []

            first_pending_action = None
            private_blocked = False

            for function_call in function_calls:

                if not private_blocked:
                    try:
                        active_state, active_action = (
                            _get_chat_authorization_blocker()
                        )
                    except Exception:
                        private_blocked = True
                        active_state = None
                        active_action = None
                    if active_action is not None:
                        if not _is_chat_visible_action(
                            active_action
                        ):
                            private_blocked = True
                        elif first_pending_action is None:
                            private_blocked = True
                        elif (
                            active_state != "pending"
                            or active_action.action_id
                            != first_pending_action.action_id
                        ):
                            private_blocked = True

                if private_blocked:
                    tool_outputs.append(
                        create_tool_output(
                            function_call.call_id,
                            {
                                "success": False,
                                "error": "protected_operation_blocked",
                            },
                        )
                    )
                    continue
                if first_pending_action is not None:
                    tool_outputs.append(
                        create_tool_output(
                            function_call.call_id,
                            {
                                "success": False,
                                "error": "authorization_pending",
                            },
                        )
                    )
                    continue
                tool_name = function_call.name


                tool_class = classify_tool(
                    tool_name
                )
                if tool_class not in (
                    DIRECT,
                    CONFIRMATION_REQUIRED,
                ):
                    tool_outputs.append(
                        create_tool_output(
                            function_call.call_id,
                            {
                                "success": False,
                                "error": "tool_validation_failed",
                            },
                        )
                    )
                    continue
                try:
                    arguments = tool_argument_validator.parse(
                        tool_name,
                        function_call.arguments,
                    )
                except ToolValidationError:
                    tool_outputs.append(
                        create_tool_output(
                            function_call.call_id,
                            {
                                "success": False,
                                "error": "tool_validation_failed",
                            },
                        )
                    )
                    continue

                print("JARVIS solicitou ferramenta: " f"{tool_name}")

                if tool_class == CONFIRMATION_REQUIRED:

                    existing_action = permission_manager.get_first_pending_action()

                    if existing_action is not None:

                        private_blocked = True
                        tool_outputs.append(
                            create_tool_output(
                                function_call.call_id,
                                {
                                    "success": False,
                                    "error": "protected_operation_blocked",
                                },
                            )
                        )
                        continue

                    else:

                        description = describe_protected_action(
                            tool_name,
                            arguments,
                        )

                        try:
                            pending_action = permission_manager.create_pending_action(
                                tool_name=tool_name,
                                arguments=arguments,
                                description=description,
                            )
                        except PendingActionConflictError:
                            private_blocked = True
                            tool_outputs.append(
                                create_tool_output(
                                    function_call.call_id,
                                    {
                                        "success": False,
                                        "error": "protected_operation_blocked",
                                    },
                                )
                            )
                            continue

                    if not _is_chat_visible_action(pending_action):
                        private_blocked = True
                        tool_outputs.append(
                            create_tool_output(
                                function_call.call_id,
                                {
                                    "success": False,
                                    "error": "protected_operation_blocked",
                                },
                            )
                        )
                        continue
                    print(
                        "Ação protegida aguardando "
                        "confirmação: "
                        f"{pending_action.action_id}"
                    )

                    pending_result = {
                        "success": False,
                        "status": "pending_confirmation",
                        "action_id": pending_action.action_id,
                        "tool_name": pending_action.tool_name,
                        "description": pending_action.description,
                        "message": (
                            "A ação não foi executada. "
                            "Está aguardando confirmação "
                            "do usuário."
                        ),
                    }

                    tool_outputs.append(
                        create_tool_output(
                            function_call.call_id,
                            pending_result,
                        )
                    )

                    if first_pending_action is None:

                        first_pending_action = pending_action

                    continue

                tool_result = execute_tool(
                    tool_name,
                    arguments,
                )

                print("Resultado da ferramenta: " f"{tool_result}")

                tool_outputs.append(
                    create_tool_output(
                        function_call.call_id,
                        tool_result,
                    )
                )

            # Em uma Conversation persistente, as function calls geradas
            # pela Response já foram adicionadas ao histórico da Conversation.
            # Adicionamos somente os respectivos function_call_output.
            client.conversations.items.create(
                conversation_id=conversation_id,
                items=tool_outputs,
            )

            # Depois de persistir os outputs das ferramentas, pedimos à IA
            # para continuar usando o estado atual da Conversation.
            if private_blocked:
                return _private_authorization_response()
            try:
                active_state, active_action = (
                    _get_chat_authorization_blocker()
                )
            except Exception:
                return _private_authorization_response()
            if active_action is not None:
                if not _is_chat_visible_action(active_action):
                    return _private_authorization_response()
                if (
                    first_pending_action is None
                    or active_state != 'pending'
                ):
                    return _private_authorization_response()
                if (
                    active_action.action_id
                    != first_pending_action.action_id
                ):
                    return _private_authorization_response()
            if first_pending_action is not None:

                return pending_action_response(first_pending_action)

            response = client.responses.create(
                model=MODEL_NAME,
                conversation=conversation_id,
                instructions=instructions,
                input=[],
                tools=ALL_TOOL_DEFINITIONS,
            )


        raise RuntimeError("Limite de chamadas de ferramentas " "atingido.")

    except HTTPException:

        raise

    except Exception as error:

        print("Erro interno OpenAI/JARVIS.")

        raise HTTPException(
            status_code=500,
            detail=("Não foi possível obter resposta da IA."),
        )


@app.post("/conversation/reset")
@require_conversation_lock
def reset_conversation():

    global conversation_id

    conversation_id = None

    conversation_store.clear_conversation_id()

    print("Conversa JARVIS reiniciada e " "conversation_id persistido removido.")

    return {
        "status": "ok",
        "message": "Conversa atual reiniciada.",
    }

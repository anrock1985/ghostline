#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void check_socket(int failed, const char *operation) {
    if (failed) {
        fprintf(stderr, "FAIL: %s, WSAGetLastError=%d\n", operation, WSAGetLastError());
        exit(EXIT_FAILURE);
    }
}

static void wait_before_exit(void) {
    puts("Нажмите Enter, чтобы закрыть окно.");
    getchar();
}

int main(void) {
    SetConsoleOutputCP(CP_UTF8);
    atexit(wait_before_exit);

    WSADATA winsock;
    int startup_error = WSAStartup(MAKEWORD(2, 2), &winsock);
    if (startup_error != 0) {
        fprintf(stderr, "FAIL: WSAStartup, error=%d\n", startup_error);
        return EXIT_FAILURE;
    }

    SOCKET listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    check_socket(listener == INVALID_SOCKET, "socket(listener)");
    struct sockaddr_in address = {0};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int address_size = sizeof(address);
    check_socket(bind(listener, (struct sockaddr *)&address, address_size) == SOCKET_ERROR, "bind");
    check_socket(listen(listener, 1) == SOCKET_ERROR, "listen");
    check_socket(getsockname(listener, (struct sockaddr *)&address, &address_size) == SOCKET_ERROR, "getsockname");

    SOCKET sender = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    check_socket(sender == INVALID_SOCKET, "socket(sender)");
    check_socket(connect(sender, (struct sockaddr *)&address, address_size) == SOCKET_ERROR, "connect");
    SOCKET receiver = accept(listener, NULL, NULL);
    check_socket(receiver == INVALID_SOCKET, "accept");
    closesocket(listener);

    printf("READY  PID=%lu  127.0.0.1:%u\n", (unsigned long)GetCurrentProcessId(), (unsigned)ntohs(address.sin_port));
    puts("Нажмите Enter в этом окне, чтобы отправить тестовое сообщение.");
    if (getchar() == EOF) {
        return EXIT_FAILURE;
    }

    static const char message[128] = "GHOSTLINE_SEND_TEST";
    const int message_size = (int)strlen(message);
    char received[sizeof(message)] = {0};
    int sent_size = send(sender, message, message_size, 0);
    check_socket(sent_size == SOCKET_ERROR, "send");
    printf("SEND %d\n", sent_size);
    check_socket(shutdown(sender, SD_SEND) == SOCKET_ERROR, "shutdown");
    int received_size = recv(receiver, received, message_size, MSG_WAITALL);
    check_socket(received_size == SOCKET_ERROR, "recv");
    printf("RECV %d\n", received_size);

    closesocket(sender);
    closesocket(receiver);
    WSACleanup();
    if (sent_size != message_size || received_size != message_size || memcmp(message, received, message_size) != 0) {
        puts("FAIL: полученные данные отличаются от ожидаемых.");
        return EXIT_FAILURE;
    }

    puts("PASS");
    return EXIT_SUCCESS;
}

import json
from collections import defaultdict
import statistics


def analyze_logs_comprehensive(filename):
    # Инициализация структур данных
    date_count = defaultdict(int)
    ip_hosts = defaultdict(set)
    user_ips = defaultdict(set)
    user_hosts = defaultdict(set)
    user_activities = defaultdict(int)
    process_chains = defaultdict(lambda: defaultdict(list))
    process_details = defaultdict(dict)  # Для хранения информации о процессах

    # Чтение и анализ логов
    with open(filename, 'r', encoding='utf-8') as f:
        for line_num, line in enumerate(f, 1):
            try:
                log = json.loads(line.strip())

                # 1. Подсчет логов по датам
                date = log['timestamp'][:10]
                date_count[date] += 1

                # 2. Анализ IP и хостов
                if 'ip' in log and 'host' in log:
                    ip_hosts[log['ip']].add(log['host'])

                # 3. Анализ пользователей
                if 'username' in log:
                    username = log['username']
                    user_activities[username] += 1

                    if 'ip' in log:
                        user_ips[username].add(log['ip'])
                    if 'host' in log:
                        user_hosts[username].add(log['host'])

                # 4. Анализ цепочек процессов
                if 'pid' in log and 'ppid' in log:
                    host = log['host']
                    pid = log['pid']
                    ppid = log['ppid']
                    process_chains[host][pid].append(ppid)

                    # Сохраняем детали процесса
                    process_details[host][pid] = {
                        'ppid': ppid,
                        'process_name': log.get('process_name', 'unknown'),
                        'uid': log.get('uid', 'unknown'),
                        'timestamp': log.get('timestamp', 'unknown')
                    }

            except (json.JSONDecodeError, KeyError):
                continue

    # Результаты анализа
    results = {}

    # 1. Аномалии количества логов по дням
    if len(date_count) > 1:
        counts = list(date_count.values())
        avg = statistics.mean(counts)
        stdev = statistics.stdev(counts) if len(counts) > 1 else 0

        anomalies = {}
        for day, count in date_count.items():
            if stdev > 0 and abs(count - avg) > 1.5 * stdev:
                anomalies[day] = count
        results['anomalies'] = anomalies
    else:
        results['anomalies'] = {}

    results['date_stats'] = dict(date_count)

    # 2. IP с наибольшим количеством хостов
    if ip_hosts:
        ip_stats = []
        for ip, hosts in ip_hosts.items():
            ip_stats.append((ip, len(hosts), sorted(hosts)))
        ip_stats.sort(key=lambda x: x[1], reverse=True)
        results['top_ips'] = ip_stats[:3]
    else:
        results['top_ips'] = []

    # 3. Подозрительные пользователи
    suspicious_users = {}
    for username in user_activities:
        reasons = []

        if len(user_ips.get(username, set())) > 1:
            reasons.append(f"доступ с {len(user_ips[username])} IP-адресов")

        if len(user_hosts.get(username, set())) > 2:
            reasons.append(f"активность на {len(user_hosts[username])} хостах")

        if user_activities[username] > 5:
            reasons.append(f"высокая активность ({user_activities[username]} действий)")

        if reasons:
            suspicious_users[username] = {
                'reasons': reasons,
                'ip_count': len(user_ips.get(username, set())),
                'host_count': len(user_hosts.get(username, set())),
                'activity_count': user_activities[username]
            }

    results['suspicious_users'] = suspicious_users
    results['all_users'] = dict(user_activities)

    # 4. Детальный анализ цепочек процессов
    chains_analysis = analyze_process_chains_detailed(process_chains, process_details)
    results['process_chains'] = chains_analysis

    return results


def analyze_process_chains_detailed(process_chains, process_details):
    chains_analysis = {
        'hosts_with_chains': [],
        'longest_chain': {'length': 0, 'host': None, 'chain': []},
        'total_chains': 0,
        'chains_by_host': {}
    }

    for host, processes in process_chains.items():
        # Построение графа процессов
        graph = {}
        for pid, ppids in processes.items():
            for ppid in ppids:
                if ppid not in graph:
                    graph[ppid] = []
                graph[ppid].append(pid)

        # Поиск всех цепочек процессов
        all_chains = []
        visited = set()

        for start_node in graph.keys():
            if start_node not in visited:
                stack = [(start_node, [])]

                while stack:
                    current_node, current_path = stack.pop()

                    if current_node in visited:
                        continue

                    visited.add(current_node)
                    new_path = current_path + [current_node]

                    # Сохраняем цепочки длиной от 3 процессов
                    if len(new_path) >= 3:
                        all_chains.append(new_path)

                        # Обновляем самую длинную цепочку
                        if len(new_path) > chains_analysis['longest_chain']['length']:
                            chains_analysis['longest_chain'] = {
                                'length': len(new_path),
                                'host': host,
                                'chain': new_path
                            }

                    # Добавляем дочерние узлы в стек
                    if current_node in graph:
                        for child in graph[current_node]:
                            if child not in visited:
                                stack.append((child, new_path))

        # Сохраняем информацию о цепочках для этого хоста
        if all_chains:
            chains_analysis['hosts_with_chains'].append(host)
            chains_analysis['total_chains'] += len(all_chains)
            chains_analysis['chains_by_host'][host] = {
                'count': len(all_chains),
                'chains': all_chains,
                'details': process_details.get(host, {})
            }

    return chains_analysis


def print_comprehensive_results(results):
    print("═" * 80)
    print("КОМПЛЕКСНЫЙ АНАЛИЗ ЛОГОВ БЕЗОПАСНОСТИ")
    print("═" * 80)

    # 1. Аномалии количества логов
    print("\n1. 📊 АНОМАЛИИ КОЛИЧЕСТВА ЛОГОВ ПО ДНЯМ")
    print("─" * 50)
    if results['anomalies']:
        for day, count in results['anomalies'].items():
            print(f"   ⚠️  {day}: {count} записей (аномалия)")
    else:
        print("   ✅ Аномалий не обнаружено")

    print(f"\n   Общая статистика по дням:")
    for day, count in results['date_stats'].items():
        print(f"   {day}: {count} записей")

    # 2. IP с наибольшим количеством хостов
    print("\n2. 🌐 IP С НАИБОЛЬШИМ КОЛИЧЕСТВОМ ХОСТОВ")
    print("─" * 50)
    if results['top_ips']:
        for i, (ip, count, hosts) in enumerate(results['top_ips'], 1):
            print(f"   {i}. {ip} - {count} хостов")
            if hosts:
                print(f"      Хосты: {', '.join(hosts)}")
    else:
        print("   ❌ IP-адреса с доступом к хостам не найдены")

    # 3. Подозрительные пользователи
    print("\n3. 👤 ПОДОЗРИТЕЛЬНЫЕ ПОЛЬЗОВАТЕЛИ")
    print("─" * 50)
    if results['suspicious_users']:
        for i, (user, data) in enumerate(results['suspicious_users'].items(), 1):
            print(f"   {i}. 🔍 {user}")
            print(f"      Действий: {data['activity_count']}, IP: {data['ip_count']}, Хостов: {data['host_count']}")
            for reason in data['reasons']:
                print(f"      ⚠️  {reason}")
    else:
        print("   ✅ Подозрительных пользователей не обнаружено")

    # 4. Цепочки процессов - ДЕТАЛЬНЫЙ ОТВЕТ
    print("\n4. 🔗 ЦЕПОЧКИ ЗАПУСКА ПРОЦЕССОВ")
    print("─" * 50)

    chains_data = results['process_chains']

    if chains_data['hosts_with_chains']:
        print(f"   ✅ Да, цепочки процессов обнаружены!")
        print(f"   📊 Всего цепочек: {chains_data['total_chains']}")
        print(f"   🖥️  Хосты с цепочками: {', '.join(chains_data['hosts_with_chains'])}")

        print(f"\n   🏆 Самая длинная цепочка:")
        longest = chains_data['longest_chain']
        if longest['length'] > 0:
            print(f"      Хост: {longest['host']}")
            print(f"      Длина: {longest['length']} процессов")
            print(f"      Цепочка PID: {' → '.join(map(str, longest['chain']))}")

        # Детали по каждому хосту
        print(f"\n   📋 Детали по хостам:")
        for host, host_data in chains_data['chains_by_host'].items():
            print(f"      🖥️  Хост: {host}")
            print(f"         Цепочек: {host_data['count']}")

            # Показываем пример цепочки с именами процессов
            if host_data['chains'] and host_data['details']:
                example_chain = host_data['chains'][0]
                print(f"         Пример цепочки:")
                chain_with_names = []
                for pid in example_chain:
                    proc_info = host_data['details'].get(pid, {})
                    proc_name = proc_info.get('process_name', f'PID:{pid}')
                    chain_with_names.append(f"{proc_name}({pid})")

                print(f"            {' → '.join(chain_with_names)}")

    else:
        print("   ❌ Цепочки процессов не обнаружены")

    # 5. Ответ на конкретный вопрос
    print("\n5. ❓ ОТВЕТ НА ВОПРОС:")
    print("─" * 50)
    if chains_data['hosts_with_chains']:
        hosts_list = ", ".join(chains_data['hosts_with_chains'])
        print(f"   ✅ Да, можно обнаружить цепочки запусков процессов!")
        print(f"   📍 Это случилось на хостах: {hosts_list}")
        print(f"   🔍 Всего обнаружено {chains_data['total_chains']} цепочек")
    else:
        print("   ❌ Нет, значительных цепочек запусков процессов не обнаружено")


# Основная программа
if __name__ == "__main__":
    filename = "log.txt"

    try:
        print("🔍 Анализ логов...")
        results = analyze_logs_comprehensive(filename)
        print_comprehensive_results(results)

    except FileNotFoundError:
        print(f"❌ Ошибка: Файл {filename} не найден")
    except Exception as e:
        print(f"❌ Ошибка при анализе логов: {e}")

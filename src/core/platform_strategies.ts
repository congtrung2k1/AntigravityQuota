import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import {logger} from '../utils/logger';

export interface process_candidate {
	pid: number;
	extension_port: number;
	csrf_token: string;
	is_hub?: boolean;
}

/**
 * Read CSRF token from the hub daemon file (~/.gemini/antigravity/daemon/hub_<port>.json)
 * if the file's pid matches the target process pid.
 */
export function read_hub_csrf_token(pid: number, port: string | number, home: string = os.homedir()): string | null {
	const file = path.join(home, '.gemini', 'antigravity', 'daemon', `hub_${port}.json`);
	if (!fs.existsSync(file)) {
		return null;
	}
	try {
		const data = JSON.parse(fs.readFileSync(file, 'utf8'));
		// pid must match: guards against a stale file left by a previous hub on the same port
		if (data?.pid !== pid) {
			logger.warn('CsrfToken', `PID ${pid}: ${file} belongs to PID ${data?.pid}, ignoring`);
		} else if (typeof data.csrfToken !== 'string' || !/^[a-zA-Z0-9-]+$/.test(data.csrfToken)) {
			logger.warn('CsrfToken', `PID ${pid}: ${file} has no valid csrfToken`);
		} else {
			logger.info('CsrfToken', `PID ${pid}: token taken from hub file ${file}`);
			return data.csrfToken;
		}
	} catch (e: any) {
		logger.warn('CsrfToken', `PID ${pid}: cannot read ${file}: ${e.message}`);
	}
	return null;
}

/**
 * Resolve CSRF token from the command line (legacy), else from the hub's daemon file
 * (~/.gemini/antigravity/daemon/hub_<hub-port>.json, agy hub 2.34+).
 */
export function resolve_csrf_token(pid: number, command_line: string, home: string = os.homedir()): string | null {
	const cli = command_line.match(/--csrf_token[=\s]+([a-zA-Z0-9-]+)/i);
	if (cli?.[1]) {
		logger.info('CsrfToken', `PID ${pid}: token taken from command line`);
		return cli[1];
	}
	const hub_port = command_line.match(/--hub-port[=\s]+(\d+)/i)?.[1];
	if (!hub_port) {
		return null;
	}
	return read_hub_csrf_token(pid, hub_port, home);
}

export interface platform_strategy {
	get_process_list_command(process_name: string | string[]): string;
	parse_process_info(stdout: string): process_candidate[];
	get_port_list_command(pid: number): string;
	parse_listening_ports(stdout: string, pid: number): number[];
	get_error_messages(): {process_not_found: string; command_not_available: string; requirements: string[]};
}

export class WindowsStrategy implements platform_strategy {
	home_dir: string = os.homedir();
	private use_powershell: boolean = true;

	set_use_powershell(use: boolean) {
		this.use_powershell = use;
	}

	is_using_powershell(): boolean {
		return this.use_powershell;
	}

	/**
	 * Determine if a command line belongs to an Antigravity process.
	 * Checks for --app_data_dir parameter, antigravity in the path, or agy --hub.
	 */
	private is_antigravity_process(command_line: string): boolean {
		const lower_cmd = command_line.toLowerCase();

		if (/--app_data_dir[=\s]+[^\s]*antigravity/i.test(command_line)) {
			logger.debug('WindowsStrategy', `Process identified as Antigravity (--app_data_dir match)`);
			return true;
		}

		if (lower_cmd.includes('antigravity')) {
			logger.debug('WindowsStrategy', `Process identified as Antigravity (path match)`);
			return true;
		}

		if (lower_cmd.includes('agy') && lower_cmd.includes('--hub')) {
			logger.debug('WindowsStrategy', `Process identified as Antigravity (agy --hub match)`);
			return true;
		}

		logger.debug('WindowsStrategy', `Process is NOT Antigravity`);
		return false;
	}

	get_process_list_command(process_name: string | string[]): string {
		const names = Array.isArray(process_name) ? process_name : [process_name];
		const filter = names.map(n => `name='${n.replace(/\.exe$/i, '')}.exe'`).join(' or ');

		if (this.use_powershell) {
			return `powershell -NoProfile -Command "Get-CimInstance Win32_Process -Filter \\"${filter}\\" | Select-Object ProcessId,CommandLine | ConvertTo-Json"`;
		}
		return `wmic process where "${filter}" get ProcessId,CommandLine /format:list`;
	}

	parse_process_info(stdout: string): process_candidate[] {
		logger.debug('WindowsStrategy', `Parsing process info (using PowerShell: ${this.use_powershell})`);

		const candidates: process_candidate[] = [];
		const trimmed = stdout.trim();
		if (!trimmed) {
			return candidates;
		}

		if (this.use_powershell || trimmed.startsWith('{') || trimmed.startsWith('[')) {
			logger.debug('WindowsStrategy', `Detected JSON output, parsing...`);

			try {
				const data = JSON.parse(trimmed);
				const items = Array.isArray(data) ? data : [data];

				logger.debug('WindowsStrategy', `JSON is an array with ${items.length} element(s)`);

				const antigravity_processes = items.filter((item: any) => item && item.ProcessId && item.CommandLine && this.is_antigravity_process(item.CommandLine));

				logger.info('WindowsStrategy', `Found ${items.length} process(es), ${antigravity_processes.length} belong to Antigravity`);

				for (const item of antigravity_processes) {
					const command_line = item.CommandLine || '';
					const pid = item.ProcessId;
					const port_match = command_line.match(/--(?:extension_server_port|hub-port)[=\s]+(\d+)/i);
					const csrf_token = resolve_csrf_token(pid, command_line, this.home_dir) || '';
					const extension_port = port_match && port_match[1] ? parseInt(port_match[1], 10) : 0;
					const is_hub = /(?:^|\s)--hub(?:\s|=|$)/i.test(command_line) || /--subclient_type[=\s]+hub\b/i.test(command_line);

					logger.debug('WindowsStrategy', `Extracted: PID=${pid}, extension_port=${extension_port}, is_hub=${is_hub}, csrf_token=${csrf_token ? csrf_token.substring(0, 8) + '...' : '(pending)'}`);
					candidates.push({pid, extension_port, csrf_token, is_hub});
				}
			} catch (e: any) {
				logger.error('WindowsStrategy', `JSON parse error: ${e.message}`);
				logger.debug('WindowsStrategy', `Raw stdout (first 500 chars): ${stdout.substring(0, 500)}`);
			}
			return candidates;
		}
		const blocks = stdout.split(/\n\s*\n/).filter(block => block.trim().length > 0);

		logger.debug('WindowsStrategy', `Fallback: Processing WMIC output with ${blocks.length} block(s)`);

		for (const block of blocks) {
			const pid_match = block.match(/ProcessId=(\d+)/);
			const command_line_match = block.match(/CommandLine=(.+)/);

			if (!pid_match || !command_line_match) {
				logger.debug('WindowsStrategy', `WMIC block skipped: missing PID or CommandLine`);
				continue;
			}

			const command_line = command_line_match[1].trim();
			logger.debug('WindowsStrategy', `WMIC: Checking PID ${pid_match[1]}`);

			if (!this.is_antigravity_process(command_line)) {
				continue;
			}

			const pid = parseInt(pid_match[1], 10);
			const port_match = command_line.match(/--(?:extension_server_port|hub-port)[=\s]+(\d+)/i);
			const csrf_token = resolve_csrf_token(pid, command_line, this.home_dir) || '';
			const extension_port = port_match && port_match[1] ? parseInt(port_match[1], 10) : 0;
			const is_hub = /(?:^|\s)--hub(?:\s|=|$)/i.test(command_line) || /--subclient_type[=\s]+hub\b/i.test(command_line);

			logger.debug('WindowsStrategy', `WMIC: Found candidate PID=${pid}, extension_port=${extension_port}, is_hub=${is_hub}`);
			candidates.push({pid, extension_port, csrf_token, is_hub});
		}

		if (candidates.length === 0) {
			logger.warn('WindowsStrategy', `WMIC: No Antigravity process found`);
		} else {
			logger.info('WindowsStrategy', `WMIC: Found ${candidates.length} Antigravity process(es)`);
		}
		return candidates;
	}

	get_port_list_command(pid: number): string {
		if (this.use_powershell) {
			return `powershell -NoProfile -Command "Get-NetTCPConnection -OwningProcess ${pid} | Where-Object { $_.State -eq 'Listen' -or ($_.State -eq 0 -and $_.LocalAddress -eq '127.0.0.1') } | Select-Object -ExpandProperty LocalPort | ConvertTo-Json"`;
		}
		return `netstat -ano | findstr "${pid}"`;
	}

	parse_listening_ports(stdout: string, pid: number): number[] {
		const ports: number[] = [];
		if (this.use_powershell) {
			try {
				const data = JSON.parse(stdout.trim());
				if (Array.isArray(data)) {
					for (const port of data) {
						if (typeof port === 'number' && !ports.includes(port)) {
							ports.push(port);
						}
					}
				} else if (typeof data === 'number') {
					ports.push(data);
				}
			} catch (e) {
				// Fallback or ignore parse errors (e.g. empty output)
			}
			return ports.sort((a, b) => a - b);
		}

		const port_regex = new RegExp(`(?:127\\.0\\.0\\.1|0\\.0\\.0\\.0|\\[::1?\\]):(\\d+)\\s+(?:0\\.0\\.0\\.0:0|\\[::\\]:0|\\*:\\*).*?\\s+${pid}$`, 'gim');
		let match;

		while ((match = port_regex.exec(stdout)) !== null) {
			const port = parseInt(match[1], 10);
			if (!ports.includes(port)) {
				ports.push(port);
			}
		}

		return ports.sort((a, b) => a - b);
	}

	get_error_messages() {
		return {
			process_not_found: this.use_powershell ? 'language_server process not found' : 'language_server process not found',
			command_not_available: this.use_powershell
				? 'PowerShell command failed; please check system permissions'
				: 'wmic/PowerShell command unavailable; please check the system environment',
			requirements: [
				'Antigravity is running',
				'language_server_windows_x64.exe process is running',
				this.use_powershell
					? 'The system has permission to run PowerShell commands (Get-CimInstance, Get-NetTCPConnection)'
					: 'The system has permission to run wmic/PowerShell and netstat commands (auto-fallback supported)',
			],
		};
	}
}

export class UnixStrategy implements platform_strategy {
	home_dir: string = os.homedir();
	private platform: string;
	constructor(platform: string) {
		this.platform = platform;
	}

	get_process_list_command(process_name: string | string[]): string {
		const names = Array.isArray(process_name) ? process_name : [process_name];
		const pattern = names.length > 1 ? `(${names.join('|')})` : names[0];

		// LC_ALL=C avoids pgrep aborting on invalid UTF-8 in unrelated process args (macOS Sequoia+).
		if (this.platform === 'darwin') {
			return `LC_ALL=C pgrep -fl "${pattern}"`;
		}
		return `LC_ALL=C pgrep -af "${pattern}"`;
	}

	/**
	 * Determine if a command line belongs to an Antigravity process.
	 * Checks for --app_data_dir parameter, antigravity in the path, or agy --hub.
	 */
	private is_antigravity_process(command_line: string): boolean {
		const lower_cmd = command_line.toLowerCase();

		if (/--app_data_dir[=\s]+[^\s]*antigravity/i.test(command_line)) {
			logger.debug('UnixStrategy', `Process identified as Antigravity (--app_data_dir match)`);
			return true;
		}

		if (lower_cmd.includes('antigravity')) {
			logger.debug('UnixStrategy', `Process identified as Antigravity (path match)`);
			return true;
		}

		if (lower_cmd.includes('agy') && lower_cmd.includes('--hub')) {
			logger.debug('UnixStrategy', `Process identified as Antigravity (agy --hub match)`);
			return true;
		}

		logger.debug('UnixStrategy', `Process is NOT Antigravity`);
		return false;
	}

	parse_process_info(stdout: string): process_candidate[] {
		const lines = stdout.split('\n').filter(line => line.trim().length > 0);
		const candidates: process_candidate[] = [];

		for (const line of lines) {
			const parts = line.trim().split(/\s+/);
			const pid = parseInt(parts[0], 10);
			if (isNaN(pid)) {
				continue;
			}
			const cmd = line.substring(line.indexOf(parts[0]) + parts[0].length).trim();

			if (!this.is_antigravity_process(cmd)) {
				continue;
			}

			const port_match = cmd.match(/--(?:extension_server_port|hub-port)[=\s]+(\d+)/i);
			const csrf_token = resolve_csrf_token(pid, cmd, this.home_dir) || '';

			candidates.push({
				pid,
				extension_port: port_match ? parseInt(port_match[1], 10) : 0,
				csrf_token,
				is_hub: /(?:^|\s)--hub(?:\s|=|$)/i.test(cmd) || /--subclient_type[=\s]+hub\b/i.test(cmd),
			});
		}

		if (candidates.length === 0) {
			logger.warn('UnixStrategy', 'No Antigravity language_server process found');
		} else {
			logger.info('UnixStrategy', `Found ${candidates.length} Antigravity process(es)`);
		}

		return candidates;
	}

	get_port_list_command(pid: number): string {
		if (this.platform === 'darwin') {
			return `lsof -nP -a -iTCP -sTCP:LISTEN -p ${pid}`;
		}
		return `ss -tlnp 2>/dev/null | grep "pid=${pid}" || lsof -nP -a -iTCP -sTCP:LISTEN -p ${pid} 2>/dev/null`;
	}

	parse_listening_ports(stdout: string, pid: number): number[] {
		const ports: number[] = [];
		const lsof_regex = new RegExp(`^\\S+\\s+${pid}\\s+.*?(?:TCP|UDP)\\s+(?:\\*|[\\d.]+|\\[[\\da-f:]+\\]):(\\d+)\\s+\\(LISTEN\\)`, 'gim');

		if (this.platform === 'darwin') {
			let match;
			while ((match = lsof_regex.exec(stdout)) !== null) {
				const port = parseInt(match[1], 10);
				if (!ports.includes(port)) {
					ports.push(port);
				}
			}
		} else {
			const ss_regex = new RegExp(`LISTEN\\s+\\d+\\s+\\d+\\s+(?:\\*|[\\d.]+|\\[[\\da-f:]*\\]):(\\d+).*?users:.*?,pid=${pid},`, 'gi');
			let match;
			while ((match = ss_regex.exec(stdout)) !== null) {
				const port = parseInt(match[1], 10);
				if (!ports.includes(port)) {
					ports.push(port);
				}
			}

			if (ports.length === 0) {
				while ((match = lsof_regex.exec(stdout)) !== null) {
					const port = parseInt(match[1], 10);
					if (!ports.includes(port)) {
						ports.push(port);
					}
				}
			}
		}

		return ports.sort((a, b) => a - b);
	}

	get_error_messages() {
		return {
			process_not_found: 'Process not found',
			command_not_available: 'Command check failed',
			requirements: ['lsof or netstat'],
		};
	}
}

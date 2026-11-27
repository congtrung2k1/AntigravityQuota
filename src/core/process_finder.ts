/**
 * Process Finder Service
 */

import {exec} from 'child_process';
import {promisify} from 'util';
import * as http from 'http';
import * as https from 'https';
import {WindowsStrategy, UnixStrategy, platform_strategy, process_candidate, read_hub_csrf_token} from './platform_strategies';
import * as process from 'process';
import {logger} from '../utils/logger';

const exec_async = promisify(exec);

export interface process_info {
	extension_port: number;
	connect_port: number;
	csrf_token: string;
	use_tls: boolean;
}

interface working_port_result {
	port: number;
	use_tls: boolean;
}

const LOG_CAT = 'ProcessFinder';

export class ProcessFinder {
	private strategy: platform_strategy;
	private process_names: string[];

	constructor() {
		logger.debug(LOG_CAT, `Initializing ProcessFinder for platform: ${process.platform}, arch: ${process.arch}`);

		if (process.platform === 'win32') {
			this.strategy = new WindowsStrategy();
			this.process_names = [
				'agy.exe',
				'language_server.exe',
				`language_server_windows_${process.arch === 'arm64' ? 'arm' : 'x64'}.exe`,
			];
		} else if (process.platform === 'darwin') {
			this.strategy = new UnixStrategy('darwin');
			this.process_names = [
				'agy',
				'language_server',
				`language_server_macos${process.arch === 'arm64' ? '_arm' : ''}`,
			];
		} else {
			this.strategy = new UnixStrategy('linux');
			this.process_names = [
				'agy',
				'language_server',
				`language_server_linux${process.arch === 'arm64' ? '_arm' : '_x64'}`,
			];
		}

		logger.info(LOG_CAT, `Target process names: ${this.process_names.join(', ')}`);
	}

	async detect_process_info(max_retries: number = 12): Promise<process_info | null> {
		logger.section(LOG_CAT, `Starting process detection (max_retries: ${max_retries})`);
		const timer = logger.time_start('detect_process_info');

		for (let i = 0; i < max_retries; i++) {
			logger.debug(LOG_CAT, `Attempt ${i + 1}/${max_retries}`);

			try {
				const cmd = this.strategy.get_process_list_command(this.process_names);
				logger.debug(LOG_CAT, `Executing process list command:\n${cmd}`);

				const {stdout, stderr} = await exec_async(cmd);

				if (stderr) {
					logger.warn(LOG_CAT, `Command stderr output: ${stderr}`);
				}

				logger.debug(LOG_CAT, `Raw stdout (${stdout.length} chars):\n${stdout}`);

				const candidates = this.strategy.parse_process_info(stdout);

				if (candidates.length > 0) {
					logger.info(LOG_CAT, `Found ${candidates.length} candidates, testing them...`);

					for (let j = 0; j < candidates.length; j++) {
						const info: process_candidate = candidates[j];
						logger.info(LOG_CAT, `Testing candidate ${j + 1}/${candidates.length} (PID: ${info.pid}, extension_port: ${info.extension_port})`);

						logger.debug(LOG_CAT, `Getting listening ports for PID: ${info.pid}`);
						const ports = await this.get_listening_ports(info.pid);
						const ports_to_test =
							info.extension_port > 0
								? [info.extension_port, ...ports.filter(p => p !== info.extension_port)]
								: ports;

						logger.debug(LOG_CAT, `Found ${ports.length} listening port(s): [${ports.join(', ')}]`);

						let csrf_token = info.csrf_token;
						if (!csrf_token && ports_to_test.length > 0) {
							for (const port of ports_to_test) {
								const token = read_hub_csrf_token(info.pid, port);
								if (token) {
									csrf_token = token;
									break;
								}
							}
						}

						if (!csrf_token) {
							logger.warn(LOG_CAT, `PID ${info.pid} has no CSRF token (CLI or daemon file), skipping`);
							continue;
						}

						if (ports_to_test.length > 0) {
							logger.debug(LOG_CAT, `Testing ports for PID ${info.pid}: [${ports_to_test.join(', ')}] (is_hub=${!!info.is_hub})...`);
							const valid = await this.find_working_port(ports_to_test, csrf_token, !!info.is_hub);

							if (valid) {
								logger.info(LOG_CAT, `SUCCESS: Valid port found: ${valid.port} (use_tls=${valid.use_tls}) for PID ${info.pid}`);
								timer();
								return {
									extension_port: info.extension_port,
									connect_port: valid.port,
									csrf_token,
									use_tls: valid.use_tls,
								};
							} else {
								logger.warn(LOG_CAT, `No ports responded successfully to health check for PID ${info.pid}`);
							}
						} else {
							logger.warn(LOG_CAT, `No listening ports found for PID ${info.pid}`);
						}
					}
				} else {
					logger.warn(LOG_CAT, `Failed to find any process candidates from command output`);
				}
			} catch (e: any) {
				logger.error(LOG_CAT, `Attempt ${i + 1} failed with error:`, {
					message: e.message,
					code: e.code,
					killed: e.killed,
					signal: e.signal,
				});

				if (e.stderr) {
					logger.error(LOG_CAT, `Command stderr: ${e.stderr}`);
				}
			}

			if (i < max_retries - 1) {
				const delay = Math.min(1000 * 2 ** i, 5000);
				logger.debug(LOG_CAT, `Waiting ${delay}ms before retry...`);
				await new Promise(r => setTimeout(r, delay));
			}
		}

		logger.error(LOG_CAT, `Process detection failed after ${max_retries} attempt(s)`);
		timer();
		return null;
	}

	private async get_listening_ports(pid: number): Promise<number[]> {
		try {
			const cmd = this.strategy.get_port_list_command(pid);
			logger.debug(LOG_CAT, `Port list command:\n${cmd}`);

			const {stdout, stderr} = await exec_async(cmd);

			if (stderr) {
				logger.warn(LOG_CAT, `Port list stderr: ${stderr}`);
			}

			logger.debug(LOG_CAT, `Port list stdout (${stdout.length} chars):\n${stdout.substring(0, 500)}${stdout.length > 500 ? '...(truncated)' : ''}`);

			const ports = this.strategy.parse_listening_ports(stdout, pid);
			logger.debug(LOG_CAT, `Parsed ports: [${ports.join(', ')}]`);

			return ports;
		} catch (e: any) {
			logger.error(LOG_CAT, `Failed to get listening ports:`, {
				message: e.message,
				code: e.code,
			});
			return [];
		}
	}

	private async find_working_port(ports: number[], csrf_token: string, is_hub: boolean = false): Promise<working_port_result | null> {
		const protocols = is_hub ? [false, true] : [true, false];

		for (const port of ports) {
			for (const use_tls of protocols) {
				const scheme = use_tls ? 'https' : 'http';
				logger.debug(LOG_CAT, `Testing port ${port} (${scheme})...`);
				const is_working = await this.test_port(port, csrf_token, use_tls);

				if (is_working) {
					logger.info(LOG_CAT, `Port ${port} (${scheme}) is working`);
					return {port, use_tls};
				} else {
					logger.debug(LOG_CAT, `Port ${port} (${scheme}) did not respond`);
				}
			}
		}
		return null;
	}

	private async test_port(port: number, csrf_token: string, use_tls: boolean = false): Promise<boolean> {
		const quota_result = await this.probe_endpoint(
			port,
			csrf_token,
			use_tls,
			'/exa.language_server_pb.LanguageServerService/RetrieveUserQuotaSummary',
			{wrapper_data: {}}
		);
		if (quota_result.ok) {
			return true;
		}

		if (quota_result.status === 404) {
			const status_result = await this.probe_endpoint(
				port,
				csrf_token,
				use_tls,
				'/exa.language_server_pb.LanguageServerService/GetUserStatus',
				{
					metadata: {
						ideName: 'antigravity',
						extensionName: 'antigravity',
						locale: 'en',
					},
				}
			);
			return status_result.ok;
		}

		return false;
	}

	private probe_endpoint(
		port: number,
		csrf_token: string,
		use_tls: boolean,
		path: string,
		payload: object
	): Promise<{ok: boolean; status?: number}> {
		return new Promise(resolve => {
			const post_data = JSON.stringify(payload);
			const scheme = use_tls ? 'https' : 'http';
			const options: https.RequestOptions = {
				hostname: '127.0.0.1',
				port,
				path,
				method: 'POST',
				headers: {
					'Content-Type': 'application/json',
					'Content-Length': Buffer.byteLength(post_data),
					'X-Codeium-Csrf-Token': csrf_token,
					'Connect-Protocol-Version': '1',
				},
				rejectUnauthorized: false,
				timeout: 5000,
			};

			logger.debug(LOG_CAT, `HTTP request to ${scheme}://127.0.0.1:${port}${options.path}`);

			const transport = use_tls ? https : http;
			const req = transport.request(options, res => {
				logger.debug(LOG_CAT, `Response from port ${port} (${scheme}): status=${res.statusCode}`);

				let body = '';
				res.on('data', chunk => (body += chunk));
				res.on('end', () => {
					if (res.statusCode && res.statusCode >= 200 && res.statusCode < 300) {
						try {
							JSON.parse(body);
							resolve({ok: true, status: res.statusCode});
						} catch {
							logger.debug(LOG_CAT, `Port ${port} (${scheme}) responded with ${res.statusCode} but body is not valid JSON`);
							resolve({ok: false, status: res.statusCode});
						}
					} else {
						resolve({ok: false, status: res.statusCode});
					}
				});
			});

			req.on('error', (err: any) => {
				logger.debug(LOG_CAT, `Port ${port} (${scheme}) connection error: ${err.code || err.message}`);
				resolve({ok: false});
			});

			req.on('timeout', () => {
				logger.debug(LOG_CAT, `Port ${port} (${scheme}) connection timeout`);
				req.destroy();
				resolve({ok: false});
			});

			req.write(post_data);
			req.end();
		});
	}
}

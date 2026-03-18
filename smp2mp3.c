#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <sys/stat.h>
#include <ctype.h>
#include <errno.h>

// Maximum path length (adjust based on your OS requirements)
#define MAX_PATH 4096
// Maximum key length supported
#define MAX_KEY_LEN 256
// Default encryption key (matches original Python implementation)
static const unsigned char DEFAULT_KEY[] = {0x9E, 0x24, 0x96, 0x49};
static const size_t DEFAULT_KEY_LEN = sizeof(DEFAULT_KEY) / sizeof(DEFAULT_KEY[0]);

/**
 * Replaces invalid filename characters with underscores
 * @param filename Input filename to clean
 * @return Cleaned filename (must be freed by caller)
 */
char* clean_filename(const char* filename) {
    if (!filename) return NULL;
    
    char* cleaned = malloc(strlen(filename) + 1);
    if (!cleaned) return NULL;
    
    int idx = 0;
    for (int i = 0; filename[i] != '\0'; i++) {
        // Replace Windows invalid filename characters
        switch (filename[i]) {
            case '<': case '>': case ':': case '"': 
            case '/': case '\\': case '|': case '?': case '*':
                cleaned[idx++] = '_';
                break;
            default:
                cleaned[idx++] = filename[i];
                break;
        }
    }
    cleaned[idx] = '\0';
    return cleaned;
}

/**
 * Performs XOR decryption on binary data with repeating key
 * @param data Input encrypted data
 * @param data_len Length of input data
 * @param key Encryption/decryption key
 * @param key_len Length of key
 * @return Decrypted data (must be freed by caller), NULL on failure
 */
unsigned char* xor_decrypt(const unsigned char* data, size_t data_len, 
                           const unsigned char* key, size_t key_len) {
    if (!data || !key || key_len == 0 || key_len > MAX_KEY_LEN) {
        fprintf(stderr, "Error: Invalid parameters for XOR decryption\n");
        return NULL;
    }
    
    unsigned char* decrypted = malloc(data_len);
    if (!decrypted) {
        perror("Error: Failed to allocate memory for decrypted data");
        return NULL;
    }
    
    for (size_t i = 0; i < data_len; i++) {
        decrypted[i] = data[i] ^ key[i % key_len];
    }
    return decrypted;
}

/**
 * Creates directory recursively (equivalent to mkdir -p)
 * @param path Directory path to create
 * @return 0 on success, -1 on failure
 */
int mkdir_recursive(const char* path) {
    char temp[MAX_PATH];
    strncpy(temp, path, MAX_PATH - 1);
    temp[MAX_PATH - 1] = '\0';
    
    char* ptr = temp;
    // Skip leading slashes
    while (*ptr == '/' || *ptr == '\\') ptr++;
    
    while ((ptr = strpbrk(ptr, "/\\")) != NULL) {
        *ptr = '\0';
        // Create directory if it doesn't exist
        if (mkdir(temp, 0755) != 0 && errno != EEXIST) {
            fprintf(stderr, "Error: Failed to create directory %s\n", temp);
            return -1;
        }
        *ptr = '/'; // Restore path separator
        ptr++;
    }
    
    // Create final directory
    if (mkdir(temp, 0755) != 0 && errno != EEXIST) {
        fprintf(stderr, "Error: Failed to create directory %s\n", temp);
        return -1;
    }
    return 0;
}

/**
 * Decrypts a single file using XOR algorithm
 * @param input_path Path to encrypted input file
 * @param output_path Path to decrypted output file
 * @param key Decryption key
 * @param key_len Length of key
 * @return 0 on success, -1 on failure
 */
int decrypt_file(const char* input_path, const char* output_path, 
                 const unsigned char* key, size_t key_len) {
    printf("Processing: %s -> %s\n", input_path, output_path);
    
    // Create output directory if needed
    char output_dir[MAX_PATH];
    strncpy(output_dir, output_path, MAX_PATH - 1);
    char* last_slash = strrchr(output_dir, '/');
    if (!last_slash) last_slash = strrchr(output_dir, '\\');
    if (last_slash) {
        *last_slash = '\0';
        if (mkdir_recursive(output_dir) != 0) {
            return -1;
        }
    }
    
    // Open input file
    FILE* infile = fopen(input_path, "rb");
    if (!infile) {
        fprintf(stderr, "Error: Failed to open input file %s - ", input_path);
        perror("");
        return -1;
    }
    
    // Get file size
    fseek(infile, 0, SEEK_END);
    size_t file_size = ftell(infile);
    fseek(infile, 0, SEEK_SET);
    
    // Read file content
    unsigned char* data = malloc(file_size);
    if (!data) {
        perror("Error: Failed to allocate memory for input data");
        fclose(infile);
        return -1;
    }
    fread(data, 1, file_size, infile);
    fclose(infile);
    
    // Perform decryption
    unsigned char* decrypted_data = xor_decrypt(data, file_size, key, key_len);
    free(data);
    if (!decrypted_data) {
        return -1;
    }
    
    // Write decrypted data to output file
    FILE* outfile = fopen(output_path, "wb");
    if (!outfile) {
        fprintf(stderr, "Error: Failed to open output file %s - ", output_path);
        perror("");
        free(decrypted_data);
        return -1;
    }
    fwrite(decrypted_data, 1, file_size, outfile);
    fclose(outfile);
    free(decrypted_data);
    
    printf("Success: Decrypted %s\n", input_path);
    return 0;
}

/**
 * Recursively decrypts all .smp files in directory structure
 * @param src_dir Source directory containing .smp files
 * @param dest_dir Destination directory for decrypted .mp3 files
 * @param key Decryption key
 * @param key_len Length of key
 * @return Number of failed files, 0 for complete success
 */
int decrypt_files_in_directory(const char* src_dir, const char* dest_dir, 
                               const unsigned char* key, size_t key_len) {
    if (!src_dir || !dest_dir || !key || key_len == 0) {
        fprintf(stderr, "Error: Invalid parameters for directory decryption\n");
        return -1;
    }
    
    // Create destination directory if it doesn't exist
    if (mkdir_recursive(dest_dir) != 0) {
        return -1;
    }
    
    // Build full path for directory traversal
    char src_path[MAX_PATH];
    snprintf(src_path, MAX_PATH, "%s", src_dir);
    
    DIR* dir = opendir(src_path);
    if (!dir) {
        fprintf(stderr, "Error: Failed to open source directory %s - ", src_path);
        perror("");
        return -1;
    }
    
    struct dirent* entry;
    int failed_count = 0;
    
    while ((entry = readdir(dir)) != NULL) {
        // Skip self and parent directory entries
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        
        char full_src[MAX_PATH];
        snprintf(full_src, MAX_PATH, "%s/%s", src_path, entry->d_name);
        
        // Check if entry is a directory
        struct stat statbuf;
        if (stat(full_src, &statbuf) == -1) {
            fprintf(stderr, "Error: Failed to get status for %s - ", full_src);
            perror("");
            failed_count++;
            continue;
        }
        
        if (S_ISDIR(statbuf.st_mode)) {
            // Recursively process subdirectory
            char full_dest[MAX_PATH];
            snprintf(full_dest, MAX_PATH, "%s/%s", dest_dir, entry->d_name);
            
            int sub_failed = decrypt_files_in_directory(full_src, full_dest, key, key_len);
            if (sub_failed > 0) {
                failed_count += sub_failed;
            }
        } else {
            // Process file if it has .smp extension
            char* ext = strrchr(entry->d_name, '.');
            if (ext && strcmp(ext, ".smp") == 0) {
                // Build destination filename with .mp3 extension
                char* cleaned_name = clean_filename(entry->d_name);
                if (!cleaned_name) {
                    fprintf(stderr, "Warning: Failed to clean filename %s\n", entry->d_name);
                    failed_count++;
                    continue;
                }
                
                // Replace .smp extension with .mp3
                char* mp3_ext = strrchr(cleaned_name, '.');
                if (mp3_ext) {
                    strcpy(mp3_ext, ".mp3");
                }
                
                char full_dest[MAX_PATH];
                snprintf(full_dest, MAX_PATH, "%s/%s", dest_dir, cleaned_name);
                
                if (decrypt_file(full_src, full_dest, key, key_len) != 0) {
                    failed_count++;
                }
                free(cleaned_name);
            }
        }
    }
    
    closedir(dir);
    return failed_count;
}

/**
 * Prints program usage instructions
 * @param program_name Name of the executable
 */
void print_usage(const char* program_name) {
    printf("Usage: %s [OPTIONS] <source_directory> <destination_directory>\n", program_name);
    printf("Decrypts all .smp files from source directory to destination directory as .mp3 files\n\n");
    printf("Options:\n");
    printf("  -k, --key HEX_KEY   Use custom XOR key (hexadecimal, e.g., \"9E249649\")\n");
    printf("  -h, --help          Show this help message\n\n");
    printf("Examples:\n");
    printf("  %s ./smp_files ./mp3_files\n", program_name);
    printf("  %s -k \"1A2B3C4D\" ./smp_files ./mp3_files\n", program_name);
}

/**
 * Converts hex string to byte array
 * @param hex_str Hexadecimal string input
 * @param out_key Output byte array (must be preallocated)
 * @param max_key_len Maximum length of output key
 * @return Length of decoded key, 0 on failure
 */
size_t hex_to_key(const char* hex_str, unsigned char* out_key, size_t max_key_len) {
    if (!hex_str || !out_key || max_key_len == 0) {
        return 0;
    }
    
    size_t hex_len = strlen(hex_str);
    if (hex_len % 2 != 0) {
        fprintf(stderr, "Error: Hex key must have even number of characters\n");
        return 0;
    }
    
    size_t key_len = hex_len / 2;
    if (key_len > max_key_len) {
        fprintf(stderr, "Error: Key too long (max %zu bytes)\n", max_key_len);
        return 0;
    }
    
    for (size_t i = 0; i < key_len; i++) {
        char hex_byte[3] = {hex_str[i*2], hex_str[i*2+1], '\0'};
        char* endptr;
        long val = strtol(hex_byte, &endptr, 16);
        
        if (*endptr != '\0' || val < 0 || val > 255) {
            fprintf(stderr, "Error: Invalid hex character at position %zu\n", i*2);
            return 0;
        }
        out_key[i] = (unsigned char)val;
    }
    
    return key_len;
}

int main(int argc, char* argv[]) {
    const char* src_dir = NULL;
    const char* dest_dir = NULL;
    unsigned char custom_key[MAX_KEY_LEN];
    size_t key_len = 0;
    
    // Parse command line arguments
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return EXIT_SUCCESS;
        } else if (strcmp(argv[i], "-k") == 0 || strcmp(argv[i], "--key") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "Error: Missing key value after %s\n", argv[i]);
                print_usage(argv[0]);
                return EXIT_FAILURE;
            }
            key_len = hex_to_key(argv[i+1], custom_key, MAX_KEY_LEN);
            if (key_len == 0) {
                return EXIT_FAILURE;
            }
            i++; // Skip next argument since we've processed it
        } else if (!src_dir) {
            src_dir = argv[i];
        } else if (!dest_dir) {
            dest_dir = argv[i];
        } else {
            fprintf(stderr, "Error: Unexpected argument %s\n", argv[i]);
            print_usage(argv[0]);
            return EXIT_FAILURE;
        }
    }
    
    // Validate required arguments
    if (!src_dir || !dest_dir) {
        fprintf(stderr, "Error: Missing source or destination directory\n");
        print_usage(argv[0]);
        return EXIT_FAILURE;
    }
    
    // Use default key if no custom key provided
    const unsigned char* key = DEFAULT_KEY;
    if (key_len == 0) {
        key_len = DEFAULT_KEY_LEN;
        printf("Info: Using default decryption key\n");
    } else {
        key = custom_key;
        printf("Info: Using custom decryption key\n");
    }
    
    // Start decryption process
    printf("\nStarting batch decryption...\n");
    printf("Source directory: %s\n", src_dir);
    printf("Destination directory: %s\n", dest_dir);
    
    int failed = decrypt_files_in_directory(src_dir, dest_dir, key, key_len);
    
    printf("\nDecryption process completed\n");
    if (failed == 0) {
        printf("Success: All files processed successfully\n");
        return EXIT_SUCCESS;
    } else {
        fprintf(stderr, "Warning: %d files failed to process\n", failed);
        return EXIT_FAILURE;
    }
}
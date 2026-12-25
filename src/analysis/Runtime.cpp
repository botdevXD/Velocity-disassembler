#include "analysis/Runtime.h"
#include "analysis/Helpers.h"
#include <algorithm>
#include <cstring>
#include <map>
#include <mutex>
#include <unordered_map>

namespace velocity_dism::analysis {

struct Known {
    const char* name;
    bool        x64;
    u8          at;
    u16         size;
    u16         holes[4];
    u64         head;
    u64         hash;
};

static constexpr Known kKnown[] = {
    {"memset", true, 0, 216, {67, 204, 208, 212}, 0xB949D2B60FD98B4CULL, 0xE026C3AFE95F8E1EULL},
    {"memset", true, 0, 223, {9, 55, 200, 214}, 0x8D4CC98B4CC18B48ULL, 0x8FE8156F45904849ULL},
    {"memset", true, 0, 400, {66, 102, 278, 286}, 0xB949D2B60FD98B4CULL, 0xCD9B3F92659F48D6ULL},
    {"memmove", true, 0, 139, {52, 118, 126, 135}, 0x8349D28B4CD98B4CULL, 0xFE670216FB1E733DULL},
    {"memmove", true, 10, 377, {6, 36, 339, 370}, 0x010C870F0FF88349ULL, 0xE8680ACE091719ADULL},
    {"memmove", true, 10, 393, {6, 36, 339, 386}, 0x010C870F0FF88349ULL, 0x34436932AD14AE11ULL},
    {"memmove", true, 10, 619, {6, 36, 338, 369}, 0x010C870F0FF88349ULL, 0xB00A023E901724F9ULL},
    {"memcmp", true, 0, 199, {}, 0x7208F88349D12B48ULL, 0x081943FC683DBB91ULL},
    {"memchr", true, 0, 110, {}, 0xB60F3B7210F88349ULL, 0xD9A0B1BD065D2E4AULL},
    {"memchr", true, 0, 144, {}, 0x010101D269D2B60FULL, 0x973445A0AEDDAF55ULL},
    {"strlen", true, 0, 168, {}, 0xA948D9F748C18B48ULL, 0x47ED6261128CEC46ULL},
    {"strcmp", true, 0, 103, {}, 0x147407C1F6D12B48ULL, 0x2CC02E8FFB391A22ULL},
    {"strncmp", true, 0, 125, {}, 0x6A74C0854DD12B48ULL, 0x9531197403CA3CABULL},
    {"strchr", true, 0, 125, {}, 0x8B44C18B4CC2B60FULL, 0x6131682164D9708BULL},
    {"strchr", true, 0, 126, {}, 0x8B44C18B4CC2B60FULL, 0x3ED7D04A4A554047ULL},
    {"strchr", true, 0, 131, {}, 0x8B44C18B48D2B60FULL, 0xD7958814DDB19722ULL},
    {"strchr", true, 0, 134, {}, 0x8B44C18B48D2B60FULL, 0x831FB0D76A69B733ULL},
    {"strchr", true, 0, 137, {}, 0x4CC2B60F18EC8348ULL, 0x331D90F050CCEABFULL},
    {"strrchr", true, 0, 297, {75}, 0xD285C18B4CC93345ULL, 0x7535BFC3A2292569ULL},
    {"strrchr", true, 0, 302, {75}, 0xD284C18B4CC93345ULL, 0x1B1C649B38DDB9B4ULL},
    {"strrchr", true, 0, 302, {75}, 0x413F75D284C18B4CULL, 0xD018905FFD532C6AULL},
    {"strrchr", true, 0, 320, {82}, 0x484675D284C18B48ULL, 0xFCED8C1B5C6673E0ULL},
    {"strrchr", true, 0, 320, {82}, 0x834675D284C18B48ULL, 0xC79422BCC2CAF058ULL},
    {"strrchr", true, 0, 329, {88}, 0x4CC0334518EC8348ULL, 0xED90EBEE5E159EF0ULL},
    {"strstr", true, 0, 499, {33}, 0x7C894808245C8948ULL, 0xA7EC91E4B27A9F52ULL},
    {"strstr", true, 0, 506, {39}, 0x74894808245C8948ULL, 0x6F833D2D025FC328ULL},
    {"strstr", true, 0, 509, {39}, 0x74894808245C8948ULL, 0x27344A18D454B02EULL},
    {"strstr", true, 0, 512, {39}, 0x74894808245C8948ULL, 0xAE34247BD4AE9927ULL},
    {"strstr", true, 0, 687, {32}, 0xB60F571024748948ULL, 0xF1BDECC35AD4F7A2ULL},
    {"strstr", true, 0, 711, {32}, 0xB60F5618246C8948ULL, 0x27B70345F5E043EDULL},
    {"strcpy", true, 0, 183, {}, 0xC2F6CA2B48D98B4CULL, 0x3DF7F12F45CF1638ULL},
    {"strncpy", true, 0, 354, {}, 0x2474C00B4DD98B4CULL, 0xE8DEA436745AA5BFULL},
    {"strcat", true, 0, 160, {}, 0x127407C1F6D98B4CULL, 0x6D4DA86E3395EEB2ULL},
    {"strncat", true, 0, 405, {}, 0x840FC00B4DD98B4CULL, 0x39A311CBDD9F329DULL},
    {"strnlen", true, 6, 385, {2}, 0xF883C98B4CDA8B4CULL, 0xC5C92B05CA90354FULL},
    {"strnlen", true, 6, 385, {2}, 0xF883C98B4CDA8B4CULL, 0x03D70E4DE4C62FACULL},
    {"strpbrk", true, 0, 526, {17, 59, 244, 495}, 0x74894808245C8948ULL, 0x1E5E18E122990425ULL},
    {"strpbrk", true, 0, 528, {17, 59, 244, 495}, 0x74894808245C8948ULL, 0xB9FE24B40B3D9DC6ULL},
    {"strcpy_s", true, 0, 126, {26, 37, 94, 105}, 0x48C98B4C28EC8348ULL, 0x66005E0F90FA834EULL},
    {"strcpy_s", true, 0, 160, {43, 54, 120, 131}, 0x74894808245C8948ULL, 0x96D2CADE054489E7ULL},
    {"strncpy_s", true, 0, 298, {90, 101, 267, 278}, 0x83485708245C8948ULL, 0xA695EEC2F4E7CE5DULL},
    {"strcat_s", true, 0, 137, {26, 37, 105, 116}, 0x48C98B4C28EC8348ULL, 0xE47330C9835A5B19ULL},
    {"strcat_s", true, 0, 168, {43, 54, 114, 125}, 0x74894810245C8948ULL, 0xA988C76070702327ULL},
    {"strncat_s", true, 0, 261, {62, 73, 235, 246}, 0x8B4D20EC83485340ULL, 0xCEFE558F6CACDF11ULL},
    {"memcpy_s", true, 0, 131, {35, 46, 88, 116}, 0x74894808245C8948ULL, 0x8A40D21E7F2C0988ULL},
    {"memmove_s", true, 0, 86, {18, 29, 54, 65}, 0x4DC08B4928EC8348ULL, 0x5F3B73D563D9B782ULL},
    {"wcslen", true, 6, 328, {2}, 0x8C0F05F883C18B4CULL, 0x6E0CEDD5A994BFA5ULL},
    {"wcsnlen", true, 6, 518, {2}, 0xF883C98B4CDA8B4CULL, 0xEC30CE2F1DC30499ULL},
    {"wcscmp", true, 0, 54, {}, 0x0F410AB70FC18B4CULL, 0xF986155AA2D0A5BCULL},
    {"wcsncmp", true, 0, 52, {}, 0xC3C0330375C0854DULL, 0xB1F8F145FDE4149AULL},
    {"wcschr", true, 0, 121, {}, 0x3345C18B4CC2B70FULL, 0x7A22B4DCE0109EA6ULL},
    {"wcschr", true, 0, 124, {}, 0x45C18B4CD2B70F44ULL, 0x691A69A2E760CEF3ULL},
    {"wcschr", true, 0, 130, {}, 0xF2C06E0F66C2B70FULL, 0xF71EBA0D96F78E1AULL},
    {"wcschr", true, 0, 133, {}, 0x6E0F4166C2B70F44ULL, 0xDD754DBF67285C5DULL},
    {"wcschr", true, 0, 145, {}, 0x146F0F6618EC8348ULL, 0x8BDCED352BA1ABA8ULL},
    {"wcsrchr", true, 6, 173, {2}, 0xCAB70F44C18B4C02ULL, 0x24DC1B6E0CE84E46ULL},
    {"wcsrchr", true, 0, 175, {11}, 0x33CAB70F44C18B4CULL, 0x77473E43728E0620ULL},
    {"wcsrchr", true, 0, 180, {11}, 0x33CAB70F44C18B4CULL, 0xA59B4DF12E6F4910ULL},
    {"wcsrchr", true, 6, 213, {2}, 0xC2B70F44C18B4802ULL, 0x4B297372A95EB511ULL},
    {"wcsrchr", true, 6, 213, {2}, 0xC2B70F44C18B4802ULL, 0x6DE4BDB01AD5A998ULL},
    {"wcsstr", true, 0, 532, {41}, 0x6C894808245C8948ULL, 0xAA3F3089F64B852DULL},
    {"wcsstr", true, 0, 534, {45}, 0x4808588948C48B48ULL, 0x84409B8B71B3586FULL},
    {"wcsstr", true, 0, 540, {46}, 0x6C894808245C8948ULL, 0xE14D87B7304FD94CULL},
    {"wcsstr", true, 0, 543, {47}, 0x4808588948C48B48ULL, 0x750089F96FE1546FULL},
    {"wcsstr", true, 0, 796, {25}, 0x4CC0331AB70F5340ULL, 0x38DD69CADBBC4F2AULL},
    {"wcsstr", true, 0, 805, {42}, 0x7C894808245C8948ULL, 0x2D638E8EB05AF51FULL},
    {"wcscpy", true, 0, 57, {20, 39}, 0x83485708245C8948ULL, 0xF6EB17C927CF3086ULL},
    {"wcsncpy", true, 0, 120, {42, 63, 86}, 0x74894808245C8948ULL, 0x9A9999C800E6923BULL},
    {"wcscat", true, 0, 47, {17, 29}, 0x83485708245C8948ULL, 0xA5EBE8639385F847ULL},
    {"wcscpy_s", true, 0, 131, {28, 39, 99, 110}, 0x48C98B4C28EC8348ULL, 0x52EE4F020E5BB5BEULL},
    {"wcscpy_s", true, 0, 164, {45, 56, 124, 135}, 0x74894808245C8948ULL, 0x9D688F0AFCBDAC81ULL},
    {"wcscat_s", true, 0, 142, {28, 39, 110, 121}, 0x48C98B4C28EC8348ULL, 0x39FD26A9CF607576ULL},
    {"wcscat_s", true, 0, 172, {45, 56, 118, 129}, 0x74894810245C8948ULL, 0xD63F38BC22729A87ULL},
    {"wcsncpy_s", true, 0, 324, {100, 111, 269, 280}, 0x8348571024748948ULL, 0x6BDD5C4303CCDED6ULL},
    {"wcspbrk", true, 0, 88, {39}, 0x83485708245C8948ULL, 0xAB67952354CD6301ULL},
    {"wcsspn", true, 0, 86, {39}, 0x74894808245C8948ULL, 0x024DFFD5AD7BDCB9ULL},
    {"wcscspn", true, 0, 86, {39}, 0x74894808245C8948ULL, 0x8647D780B42720D4ULL},
    {"wmemset", true, 0, 40, {}, 0x4DC98B4C08EC8348ULL, 0xB883C67E82012137ULL},
    {"_stricmp", true, 6, 106, {2, 93, 101}, 0x75C98B4CD28B4C00ULL, 0x275507692237B3B2ULL},
    {"_stricmp", true, 6, 111, {2, 98, 106}, 0x75C98B4CD28B4C00ULL, 0x99E614942A3585B2ULL},
    {"_strnicmp", true, 8, 132, {4, 117, 126}, 0x4CDA8B48D08B4D00ULL, 0xB9F5C3529E06861BULL},
    {"_strnicmp", true, 6, 133, {2, 120, 128}, 0x75D18B4CDA8B4C00ULL, 0xF4E3523D2DDE9DEDULL},
    {"_memicmp", true, 0, 243, {17, 157, 168, 231}, 0x74894808245C8948ULL, 0x26B14440D240164AULL},
    {"_memicmp", true, 0, 262, {17, 155, 166, 220}, 0x74894808245C8948ULL, 0xD8235FC2F6B6CFF5ULL},
    {"strtok", true, 0, 46, {17, 42}, 0x83485708245C8948ULL, 0xAE06770178DD4FA6ULL},
    {"strtok_s", true, 11, 265, {7, 28, 39, 54}, 0x4024448948C43348ULL, 0x5EE10BD58192D29EULL},
    {"strtok_s", true, 11, 282, {7, 28, 39, 54}, 0x4024448948C43348ULL, 0xCCF71E7A0739DB08ULL},
    {"memset", false, 0, 346, {53, 72, 192}, 0x2444B60F0C244C8BULL, 0xB65FFADFE93D6740ULL},
    {"memmove", false, 0, 545, {52, 71, 101, 115}, 0x4C8B1024748B5657ULL, 0xED5E2720C6A57B71ULL},
    {"memcmp", false, 0, 3736, {837, 3724, 3728, 3732}, 0x8B105D8B53EC8B55ULL, 0xF2A985F314A22E62ULL},
    {"memcmp", false, 0, 3888, {878, 3876, 3880, 3884}, 0x8B105D8B53EC8B55ULL, 0xB54CCBBC2EB70825ULL},
    {"memcmp", false, 0, 4944, {1092, 4932, 4936, 4940}, 0xC18B104D8BEC8B55ULL, 0x28280327096E1998ULL},
    {"memcmp", false, 0, 5788, {29, 1777, 5780, 5784}, 0xEC8310458BEC8B55ULL, 0xD578C8DBB3B1030BULL},
    {"memcmp", false, 0, 7260, {22, 1851, 7252, 7256}, 0xEC8310558BEC8B55ULL, 0xD59A234EC8A93A8BULL},
    {"memchr", false, 0, 173, {}, 0x74C085530C24448BULL, 0xF222DEA39E71AE95ULL},
    {"strlen", false, 0, 139, {}, 0x0003C1F704244C8BULL, 0x299D40FDF75765C5ULL},
    {"strcmp", false, 0, 140, {}, 0x08244C8B0424548BULL, 0x582843CEAD1BA4C3ULL},
    {"strncmp", false, 0, 120, {}, 0x548B0C244C8B5653ULL, 0x92A6F2B9796784E1ULL},
    {"strchr", false, 6, 110, {2}, 0x082444B60F5F7201ULL, 0x58355109F4D888B8ULL},
    {"strrchr", false, 10, 311, {6}, 0x8B000000FD820F01ULL, 0x54DADD7C2536B8C5ULL},
    {"strstr", false, 0, 611, {13, 594}, 0x0424448B08244C8BULL, 0x00D715166E576D8AULL},
    {"strstr", false, 0, 619, {13, 602}, 0x0424448B08244C8BULL, 0xB9F822E8790778F7ULL},
    {"strcpy", false, 0, 248, {}, 0x8D6EEB08247C8B57ULL, 0x4DFF77CFF6A841BAULL},
    {"strncpy", false, 0, 292, {}, 0x0FC985570C244C8BULL, 0x581523AF93503DB1ULL},
    {"strcat", false, 0, 232, {}, 0x03C1F75704244C8BULL, 0x464FF612FB9CF65AULL},
    {"strncat", false, 0, 309, {}, 0x0FC985570C244C8BULL, 0x9F89AD62B184E36BULL},
    {"strnlen", false, 10, 352, {6}, 0x938C0F05F8835756ULL, 0x1002B07581275E02ULL},
    {"strpbrk", false, 0, 64, {}, 0x5050C03356EC8B55ULL, 0x182CE7E83E89B74AULL},
    {"strspn", false, 0, 70, {}, 0x5050C03356EC8B55ULL, 0x477A4675D9EAF82DULL},
    {"strcspn", false, 0, 70, {}, 0x5050C03356EC8B55ULL, 0xF86FED5216B85420ULL},
    {"strcpy_s", false, 0, 120, {32, 43, 89, 100}, 0x7D8B57EC8B55FF8BULL, 0x165CA3B14B7DE3B4ULL},
    {"strcpy_s", false, 0, 136, {42, 53, 106, 117}, 0x8B5351EC8B55FF8BULL, 0xC25D4220897F732AULL},
    {"strncpy_s", false, 0, 242, {67, 78, 206, 217}, 0x458B51EC8B55FF8BULL, 0xD51F505EE968C563ULL},
    {"strcat_s", false, 0, 132, {47, 58, 101, 112}, 0x7D8B57EC8B55FF8BULL, 0x841C7CD6C28099B4ULL},
    {"strcat_s", false, 0, 148, {63, 74, 118, 129}, 0x8B5351EC8B55FF8BULL, 0x1C17DB1730C166A0ULL},
    {"strncat_s", false, 0, 225, {67, 78, 110, 121}, 0x14458BEC8B55FF8BULL, 0x45138FF483B2A84FULL},
    {"memcpy_s", false, 0, 100, {26, 37, 69, 88}, 0x758B56EC8B55FF8BULL, 0x8F3BB7594E781D3BULL},
    {"memmove_s", false, 0, 81, {20, 31, 55, 66}, 0x14458BEC8B55FF8BULL, 0xF7F79847AE78DA58ULL},
    {"wcslen", false, 10, 290, {6}, 0x558B7A7C05F88356ULL, 0x44B364F3F8E1CE96ULL},
    {"wcsnlen", false, 10, 469, {6}, 0xC88C0F05F8835756ULL, 0xD3FA9DAA23B43FABULL},
    {"wcsnlen", false, 10, 469, {6}, 0xC88C0F05F8835756ULL, 0xD475A37E66DEAF01ULL},
    {"wcscmp", false, 0, 70, {}, 0x758B56EC8B55FF8BULL, 0xCC20D8B97A36748AULL},
    {"wcsncmp", false, 0, 67, {}, 0x10558BEC8B55FF8BULL, 0x31392D505D5BF9FAULL},
    {"wcschr", false, 9, 154, {5}, 0x0C558B66084D8B01ULL, 0x427E2E58CE4D99C2ULL},
    {"wcschr", false, 9, 189, {5}, 0x6656084D8B327D01ULL, 0x194910A843F9E801ULL},
    {"wcschr", false, 9, 192, {5}, 0xB70F347D084D8B01ULL, 0xC085BA165F9D2CA4ULL},
    {"wcschr", false, 0, 199, {29}, 0xF0E4835151DC8B53ULL, 0x4A10457C78CD8CD9ULL},
    {"wcsrchr", false, 0, 162, {8}, 0x3D83F63356EC8B55ULL, 0x1DC6278043FFCBB0ULL},
    {"wcsrchr", false, 0, 162, {13}, 0x7D8B665756EC8B55ULL, 0xC53DE3D80EF9C482ULL},
    {"wcsrchr", false, 0, 164, {8}, 0x3D83F63356EC8B55ULL, 0x2FE8E77702E230DFULL},
    {"wcsrchr", false, 0, 218, {13}, 0x758B665651EC8B55ULL, 0x748C53F47E00246BULL},
    {"wcsrchr", false, 0, 234, {15}, 0x665608EC83EC8B55ULL, 0x0BC810C15D7CEDC5ULL},
    {"wcsstr", false, 0, 619, {52}, 0xF0E4835151DC8B53ULL, 0xCA67B94170B90287ULL},
    {"wcsstr", false, 0, 632, {39, 475}, 0x8B570CEC83EC8B55ULL, 0x60320F9222A3A340ULL},
    {"wcsstr", false, 0, 636, {52}, 0xF0E4835151DC8B53ULL, 0x757F653D6A761514ULL},
    {"wcsstr", false, 0, 654, {39, 486}, 0x4D8B0CEC83EC8B55ULL, 0x2538051D6171EEFCULL},
    {"wcsstr", false, 0, 820, {31}, 0x4D8B08EC83EC8B55ULL, 0xED6B134D021A5DA7ULL},
    {"wcsstr", false, 0, 845, {35}, 0x4D8B0CEC83EC8B55ULL, 0xA2E1CDC738F431BAULL},
    {"wcscpy", false, 0, 41, {11, 29}, 0x758B56EC8B55FF8BULL, 0xBF234EB843CA7F7DULL},
    {"wcsncpy", false, 0, 70, {17, 33, 56}, 0x8B5653EC8B55FF8BULL, 0xB657FE9923E1F03DULL},
    {"wcscpy_s", false, 0, 126, {34, 45, 95, 106}, 0x7D8B57EC8B55FF8BULL, 0xE3891199B567DDC9ULL},
    {"wcscpy_s", false, 0, 141, {44, 55, 111, 122}, 0x8B5351EC8B55FF8BULL, 0x032AB49937A2129EULL},
    {"wcscat_s", false, 0, 138, {52, 63, 107, 118}, 0x7D8B57EC8B55FF8BULL, 0xD7BAEC3C440D0A4EULL},
    {"wcscat_s", false, 0, 154, {68, 79, 124, 135}, 0x8B5351EC8B55FF8BULL, 0xD4B50E2957EFD530ULL},
    {"wcsncpy_s", false, 0, 263, {70, 81, 227, 238}, 0x458B51EC8B55FF8BULL, 0x4813ADB224619F34ULL},
    {"wcspbrk", false, 0, 63, {26}, 0x758B56EC8B55FF8BULL, 0x38A3403388B0056AULL},
    {"wcsspn", false, 0, 71, {35}, 0x575653EC8B55FF8BULL, 0xF120D8C1FE15E6E3ULL},
    {"wcscspn", false, 0, 71, {35}, 0x575653EC8B55FF8BULL, 0xFFD8C80B6FBB6224ULL},
    {"wmemset", false, 0, 44, {}, 0x104D8BEC8B55FF8BULL, 0xA5CEE1D6D9D384BDULL},
    {"_stricmp", false, 11, 120, {7, 91, 111}, 0x57085D8B53587500ULL, 0x581620D960F81100ULL},
    {"_stricmp", false, 11, 123, {7, 94, 114}, 0x57085D8B535B7500ULL, 0x7F1433E8713830ECULL},
    {"_strnicmp", false, 11, 89, {7, 49, 64, 80}, 0x458B08558B367500ULL, 0x1C33BA0544E31771ULL},
    {"_wcsicmp", false, 11, 70, {7, 36, 48, 61}, 0x458B084D8B267500ULL, 0x6B68FA803A22C380ULL},
    {"_wcsnicmp", false, 11, 73, {7, 36, 43, 64}, 0x458B084D8B267500ULL, 0xBC6254C6C1BA5F1EULL},
    {"_memicmp", false, 0, 99, {10, 32, 43, 71}, 0x18EC83EC8B55FF8BULL, 0xFF8EBD9A5C1E2B8AULL},
    {"strtok_s", false, 0, 225, {9, 33, 44, 57}, 0x28EC83EC8B55FF8BULL, 0xBF8DEDC661E26C66ULL},
    {"strtok_s", false, 0, 225, {9, 33, 44, 57}, 0x28EC83EC8B55FF8BULL, 0x5B2AB17419FFEF38ULL},
};

static bool matches(const Known& k, const u8* at) {
    constexpr u64 kPrime = 0x100000001B3ULL;
    u64 h = 0xCBF29CE484222325ULL;
    u32 i = 0;
    const auto upTo = [&](u32 end) { for (; i < end; ++i) h = (h ^ at[i]) * kPrime; };
    for (u32 n = 0; n < 4 && k.holes[n]; ++n) {
        upTo(k.holes[n]);
        for (const u32 end = std::min<u32>(k.size, k.holes[n] + 4u); i < end; ++i) h *= kPrime;
    }
    upTo(k.size);
    return h == k.hash;
}

std::vector<std::pair<u32, std::string>> runtimeNames(const Program& prog, ThreadPool& pool) {
    std::vector<std::pair<u32, std::string>> out;
    const Image& img = *prog.image();
    if (img.format() != Format::PE) return out;
    std::map<u8, std::unordered_multimap<u64, const Known*>> tables;
    std::vector<u64> maybe(1024, 0);
    const auto bitOf = [](u64 head) { return head * 0x9E3779B97F4A7C15ull >> 48; };
    for (const Known& k : kKnown) if (k.x64 == img.is64()) { tables[k.at].emplace(k.head, &k); maybe[bitOf(k.head) >> 6] |= 1ull << (bitOf(k.head) & 63); }
    const FunctionMap& fns = prog.functions();
    std::vector<std::pair<u32, const char*>> found;
    std::mutex lock;
    pool.parallelWork(0, fns.size(), 4096, [&](size_t i, unsigned) {
        const VA va = fns.at(i).entry;
        const u64 rva = img.vaToRVA(va);
        if (const char* name = helperAt(img, va).name) {
            std::lock_guard<std::mutex> hold(lock);
            found.push_back({(u32)rva, name});
            return;
        }
        for (const auto& [at, by] : tables) {
            u64 head = 0;
            if (!img.vaInImage(va, at + 8u)) return;
            std::memcpy(&head, img.imageData() + rva + at, 8);
            if (const u64 bit = bitOf(head); !(maybe[bit >> 6] >> (bit & 63) & 1)) continue;
            for (auto [it, end] = by.equal_range(head); it != end; ++it) {
                if (!img.vaInImage(va, it->second->size) || !matches(*it->second, img.imageData() + rva)) continue;
                std::lock_guard<std::mutex> hold(lock);
                found.push_back({(u32)rva, it->second->name});
                return;
            }
        }
    });
    std::sort(found.begin(), found.end(), [](const auto& a, const auto& b) { return a.first < b.first; });
    std::map<std::string, int> count;
    for (const auto& [rva, name] : found) {
        const int n = count[name]++;
        out.push_back({rva, n ? std::string(name) + "_" + std::to_string(n - 1) : name});
    }
    return out;
}

}

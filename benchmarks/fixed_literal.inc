case 5: x=100000; break;
            case 6: x=((i&1)?-1:1)*(i/2+1)*100000; break;
            case 7: x=(i&1)?0:std::bit_cast<S>(W(i+1)*0x9e3779b97f4a7c15ULL); break;
            case 8:
            case 9: {
                W high=W(i+1)*0x9e3779b97f4a7c15ULL;
                W low=high^(high>>23)^(high>>41);
                bool exact=((high>>53)^(low>>9))&1;
                x=exact?(group==8?0:((i&1)?-1:1)*(i+1)*100000):std::bit_cast<S>(low|1);
                break;
            }
